// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[test]
fn current_platform_network_failure_is_not_a_stale_dns_scope() {
    for admission in [
        crate::NetworkAdmissionError::NoDefaultPath,
        crate::NetworkAdmissionError::FixedInterfaceUnavailable,
        crate::NetworkAdmissionError::FixedSourceAddressUnavailable,
    ] {
        assert_eq!(
            map_platform_failure(PlatformNetworkError::NetworkAdmission(admission)),
            LookupFailure::Network
        );
    }
    for reason in [
        crate::PlatformPolicyError::InterfaceUnavailable,
        crate::PlatformPolicyError::SourceAddressUnavailable,
    ] {
        assert_eq!(
            map_platform_failure(PlatformNetworkError::PolicyDenied { reason }),
            LookupFailure::Network
        );
    }
    for admission in [
        crate::NetworkAdmissionError::StaleResolverScope,
        crate::NetworkAdmissionError::StaleCandidate,
    ] {
        assert_eq!(
            map_platform_failure(PlatformNetworkError::NetworkAdmission(admission)),
            LookupFailure::NetworkScope
        );
    }
    assert_eq!(
        map_platform_failure(PlatformNetworkError::NetworkAdmission(
            crate::NetworkAdmissionError::Stopped
        )),
        LookupFailure::Cancelled
    );
}

#[tokio::test(flavor = "current_thread")]
async fn stale_dns_scope_rejects_udp_tcp_and_last_io_without_socket_work() {
    let path = crate::NetworkPath::new(crate::PathId(7), Some("127.0.0.1".parse().unwrap()));
    let authority = crate::NetworkAuthority::from_snapshot(crate::NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: 1,
        default_ipv4: Some(path.id),
        paths: vec![path.clone()],
        resolver_view: 1,
    })
    .unwrap();
    let old_scope = authority.resolver_scope();
    authority
        .apply_snapshot(crate::NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: 2,
            default_ipv4: Some(path.id),
            paths: vec![path],
            resolver_view: 2,
        })
        .unwrap();
    let platform = PlatformNetwork::default().with_network_authority(authority);
    let query = build_dns_query("scope.example", QueryFamily::Ipv4, 1).unwrap();
    let (_sender, cancellation) = watch::channel(false);
    let cancellation_token = CancellationToken::new();
    let target = "127.0.0.1:9".parse().unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    assert_eq!(
        query_udp(
            &query,
            target,
            DirectQueryNet {
                deadline,
                cancellation: cancellation.clone(),
                platform: &platform,
                network_cancellation: &cancellation_token,
                scope: Some(old_scope),
            },
            None
        )
        .await
        .unwrap_err(),
        LookupFailure::NetworkScope
    );
    assert_eq!(
        query_tcp(
            &query,
            target,
            None,
            DirectQueryNet {
                deadline,
                cancellation,
                platform: &platform,
                network_cancellation: &cancellation_token,
                scope: Some(old_scope),
            },
        )
        .await
        .unwrap_err(),
        LookupFailure::NetworkScope
    );
    let polled = AtomicBool::new(false);
    assert_eq!(
        with_dns_path_admission(&platform, None, Some(old_scope), async {
            polled.store(true, Ordering::Release);
            Ok(())
        })
        .await,
        Err(LookupFailure::NetworkScope)
    );
    assert!(!polled.load(Ordering::Acquire));
    assert_eq!(platform.report().sockets_created(), 0);
    assert_eq!(platform.report().sockets_bound(), 0);
    assert_eq!(platform.report().connects_started(), 0);
}
use bytes::Bytes;
use http::{Request, Response, StatusCode, Version};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, date_time_ymd,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig, ServerConnection};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, UdpSocket as StdUdpSocket};
use std::sync::Barrier;
use tokio::net::TcpListener as TokioTcpListener;
use tokio::task::JoinSet;

use crate::tls_stream::DnsTlsStream as RustlsAsyncStream;
use weneed_config_adapter::parse_native_config_json;

#[test]
fn a9_scoped_pre_cancel_does_not_admit_or_open_dns_io() {
    let fixture = UdpFixture::spawn(UdpBehavior::Silent);
    let parts = spawn_configured_network(&classic_plan(fixture.address, 2_000, false)).unwrap();
    let cancellation = CancellationToken::new();
    cancellation.cancel();
    let error = parts
        .resolver
        .lookup_with_context(
            &DomainName::new("pre-cancel.scope.test").unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(1),
            &cancellation,
        )
        .unwrap_err();
    assert!(error.to_string().contains("cancelled"));
    assert_eq!(fixture.requests.load(Ordering::Acquire), 0);
    assert!(!parts.resolver.shared.is_cancelled());
    let report = parts.owner.finish().unwrap();
    assert_eq!(report.commands_admitted(), 0);
    assert_eq!(report.udp_queries(), 0);
}

#[test]
fn a9_scoped_udp_cancel_keeps_owner_alive_and_discards_late_cache() {
    let answer = "127.0.0.2".parse::<IpAddr>().unwrap();
    let fixture = UdpFixture::spawn(UdpBehavior::DelayFirst {
        address: answer,
        ttl: 60,
        delay: Duration::from_millis(400),
    });
    let parts = spawn_configured_network(&classic_plan(fixture.address, 2_000, false)).unwrap();
    let cancellation = CancellationToken::new();
    let request_cancel = cancellation.clone();
    let resolver = parts.resolver.clone();
    let lookup = thread::spawn(move || {
        resolver.lookup_with_context(
            &DomainName::new("cancel.scope.test").unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(2),
            &request_cancel,
        )
    });
    wait_for_atomic(&fixture.requests, 1, "scoped UDP request was not received");
    let started = Instant::now();
    cancellation.cancel();
    assert!(
        lookup
            .join()
            .unwrap()
            .unwrap_err()
            .to_string()
            .contains("cancelled")
    );
    assert!(started.elapsed() < CANCELLATION_BOUND + Duration::from_millis(250));
    assert!(!parts.resolver.shared.is_cancelled());
    assert_eq!(
        lookup_v4(&parts, "cancel.scope.test").unwrap(),
        vec![answer]
    );
    assert_eq!(
        lookup_v4(&parts, "cancel.scope.test").unwrap(),
        vec![answer]
    );
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.requests.load(Ordering::Acquire), 2);
    assert_eq!(report.cache_inserts(), 1);
    assert_eq!(report.cache_hits(), 1);
}

#[test]
fn a9_scoped_deadline_closes_configured_tcp_without_resetting_budget() {
    let fixture = TcpFixture::spawn(TcpBehavior::Silent);
    let parts =
        spawn_configured_network(&tcp_local_plan(fixture.address, 2_000, false)).unwrap();
    let started = Instant::now();
    let error = parts
        .resolver
        .lookup_with_context(
            &DomainName::new("deadline.scope.test").unwrap(),
            ResolveQuery::IPV4,
            started + Duration::from_millis(100),
            &CancellationToken::new(),
        )
        .unwrap_err();
    assert!(error.to_string().contains("deadline"));
    assert!(started.elapsed() < Duration::from_secs(1));
    wait_for_tcp_queries(&fixture, 1);
    wait_for_atomic(
        &fixture.peer_closes,
        1,
        "scoped deadline left TCP query open",
    );
    assert!(!parts.resolver.shared.is_cancelled());
    assert_eq!(fixture.forced_stops.load(Ordering::Acquire), 0);
    let report = parts.owner.finish().unwrap();
    assert_eq!(report.cache_inserts(), 0);
    assert_eq!(report.configured_tcp_queries(), 1);
}

#[test]
fn a9_scoped_cancel_wins_paused_publication_without_stopping_next_lookup() {
    let answer = "127.0.0.3".parse::<IpAddr>().unwrap();
    let fixture = UdpFixture::spawn(UdpBehavior::Answer {
        address: answer,
        ttl: 60,
    });
    let parts = spawn_configured_network(&classic_plan(fixture.address, 1_000, false)).unwrap();
    let (reached, release) = pause_next_publication(&parts);
    let cancellation = CancellationToken::new();
    let request_cancel = cancellation.clone();
    let resolver = parts.resolver.clone();
    let lookup = thread::spawn(move || {
        resolver.lookup_with_context(
            &DomainName::new("publication.scope.test").unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(2),
            &request_cancel,
        )
    });
    reached.recv_timeout(Duration::from_secs(1)).unwrap();
    cancellation.cancel();
    assert!(
        lookup
            .join()
            .unwrap()
            .unwrap_err()
            .to_string()
            .contains("cancelled")
    );
    *lock_recover(&parts.resolver.shared.publication_test_hook) = None;
    release.send(()).unwrap();
    assert_eq!(
        lookup_v4(&parts, "publication.scope.test").unwrap(),
        vec![answer]
    );
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.requests.load(Ordering::Acquire), 2);
    assert_eq!(report.cache_inserts(), 1);
    assert_eq!(report.lookups_succeeded(), 1);
}

#[test]
fn a9_scoped_dial_cancel_drops_unpublished_connected_socket() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream.read(&mut [0; 1]).unwrap()
    });
    let plan = hosts_plan(&[("after-dial.scope.test", "127.0.0.1")]);
    let parts = spawn_configured_network(&plan).unwrap();
    let (reached, release) = pause_next_publication(&parts);
    let cancellation = CancellationToken::new();
    let request_cancel = cancellation.clone();
    let dialer = parts.dialer.clone();
    let dial = thread::spawn(move || {
        dialer.dial_with_context(
            &Destination::new(Network::Tcp, Host::Ip(target.ip()), target.port()),
            Instant::now() + Duration::from_secs(2),
            &request_cancel,
        )
    });
    reached.recv_timeout(Duration::from_secs(1)).unwrap();
    cancellation.cancel();
    assert!(dial.join().unwrap().is_err());
    *lock_recover(&parts.resolver.shared.publication_test_hook) = None;
    release.send(()).unwrap();
    assert_eq!(peer.join().unwrap(), 0);
    assert_eq!(
        lookup_v4(&parts, "after-dial.scope.test").unwrap(),
        vec![target.ip()]
    );
    let report = parts.owner.finish().unwrap();
    assert_eq!(report.dials_succeeded(), 0);
    assert_eq!(report.lookups_succeeded(), 1);
}

#[test]
fn a9_scoped_doh_body_cancel_resets_request_and_preserves_owner() {
    let fixture = DohFixture::spawn(DohBehavior::SilentResponseBody);
    let dns = serde_json::json!({
        "ipStrategy": "ipv4Only",
        "resolvers": [
            {
                "tag": "local-hosts",
                "type": "hosts",
                "settings": {"entries": {"after-doh.scope.test": "127.0.0.1"}}
            },
            {
                "tag": "doh",
                "type": "https",
                "server": {"address": fixture.address.ip().to_string(), "port": fixture.address.port()},
                "settings": {"path": "/dns-query"},
                "tls": {"trust": {"caCerts": [fixture.ca_pem]}},
                "ipStrategy": "ipv4Only",
                "timeoutSecs": 2
            }
        ],
        "rules": [
            {"when": {"domain": ["after-doh.scope.test"]}, "action": {"type": "route", "resolver": "local-hosts"}}
        ],
        "final": "doh"
    })
    .to_string();
    let plan = prepare_native_dns(&dns).unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    let cancellation = CancellationToken::new();
    let request_cancel = cancellation.clone();
    let resolver = parts.resolver.clone();
    let lookup = thread::spawn(move || {
        resolver.lookup_with_context(
            &DomainName::new("pending-doh.scope.test").unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(2),
            &request_cancel,
        )
    });
    wait_for_atomic(&fixture.requests, 1, "scoped DoH request was not received");
    cancellation.cancel();
    assert!(
        lookup
            .join()
            .unwrap()
            .unwrap_err()
            .to_string()
            .contains("cancelled")
    );
    wait_for_atomic(
        &fixture.stream_resets,
        1,
        "scoped DoH cancellation left its stream open",
    );
    assert_eq!(
        lookup_v4(&parts, "after-doh.scope.test").unwrap(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
    );
    assert!(!parts.resolver.shared.is_cancelled());
    let report = parts.owner.finish().unwrap();
    wait_for_atomic_value(
        &fixture.active_connections,
        0,
        "DoH owner did not close its carrier",
    );
    assert_eq!(report.cache_inserts(), 0);
    assert_eq!(report.lookups_succeeded(), 1);
    fixture.assert_healthy();
}

#[derive(Default)]
struct RecordingSocketPolicy {
    descriptors: Mutex<Vec<crate::PlatformSocketDescriptor>>,
}

impl crate::PlatformSocketPolicy for RecordingSocketPolicy {
    fn protect(
        &self,
        descriptor: crate::PlatformSocketDescriptor,
        socket: crate::PlatformSocketRef<'_>,
    ) -> Result<(), crate::PlatformPolicyError> {
        if let Ok(Some(address)) = socket.local_addr() {
            assert_eq!(address.port(), 0, "policy must run before source bind");
        }
        lock_recover(&self.descriptors).push(descriptor);
        Ok(())
    }
}

fn recording_platform(
    purposes: &[crate::PlatformNetworkPurpose],
) -> (Arc<RecordingSocketPolicy>, crate::PlatformNetwork) {
    let coverage = purposes.iter().copied().fold(
        crate::PlatformNetworkCoverage::none(),
        crate::PlatformNetworkCoverage::with,
    );
    let policy = Arc::new(RecordingSocketPolicy::default());
    let platform = crate::PlatformNetwork::new(Arc::clone(&policy), coverage);
    (policy, platform)
}

fn recorded_socket_events(
    policy: &RecordingSocketPolicy,
) -> Vec<(
    u64,
    crate::PlatformNetworkPurpose,
    crate::PlatformSocketKind,
    crate::PlatformAddressFamily,
)> {
    lock_recover(&policy.descriptors)
        .iter()
        .map(|descriptor| {
            (
                descriptor.attempt_id(),
                descriptor.purpose(),
                descriptor.kind(),
                descriptor.family(),
            )
        })
        .collect()
}

fn prepare_native_dns(source: &str) -> Result<PreparedDnsPlan, ConfigDrivenDnsCapabilityError> {
    let core_json = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [{{
                "tag": "local",
                "protocol": "socks",
                "listen": {{"address": "127.0.0.1", "port": 10899}},
                "settings": {{"versions": ["5"], "udpRelay": false}}
            }}],
            "outbound": [{{"tag": "direct", "protocol": "direct"}}],
            "dns": {source},
            "route": {{"final": "direct"}}
        }}"#
    );
    let plan = parse_native_config_json(&core_json).expect("test native DNS JSON must parse");
    prepare_dns_plan_with_remote(plan.dns())
}

fn hosts_plan(entries: &[(&str, &str)]) -> PreparedDnsPlan {
    let mut map = serde_json::Map::new();
    for (name, ip) in entries {
        map.insert((*name).to_owned(), serde_json::Value::String((*ip).to_owned()));
    }
    let dns = serde_json::json!({
        "resolvers": [{
            "tag": "local-hosts",
            "type": "hosts",
            "settings": {"entries": map}
        }],
        "final": "local-hosts"
    })
    .to_string();
    prepare_native_dns(&dns).unwrap()
}

fn timeout_secs_from_ms(timeout_ms: u64) -> u64 {
    timeout_ms.div_ceil(1_000).max(1)
}

fn classic_plan(server: SocketAddr, timeout_ms: u64, disable_cache: bool) -> PreparedDnsPlan {
    let timeout_secs = timeout_secs_from_ms(timeout_ms);
    prepare_native_dns(&format!(
        r#"{{
            "ipStrategy": "ipv4Only",
            "resolvers": [{{
                "tag": "udp",
                "type": "udp",
                "server": {{"address": "{}", "port": {}}},
                "retries": 0,
                "ipStrategy": "ipv4Only",
                "timeoutSecs": {timeout_secs},
                "disableCache": {disable_cache}
            }}],
            "final": "udp"
        }}"#,
        server.ip(),
        server.port()
    ))
    .unwrap()
}

fn dual_plan(server: SocketAddr, timeout_ms: u64) -> PreparedDnsPlan {
    let timeout_secs = timeout_secs_from_ms(timeout_ms);
    prepare_native_dns(&format!(
        r#"{{
            "resolvers": [{{
                "tag": "udp",
                "type": "udp",
                "server": {{"address": "{}", "port": {}}},
                "retries": 0,
                "timeoutSecs": {timeout_secs}
            }}],
            "final": "udp"
        }}"#,
        server.ip(),
        server.port()
    ))
    .unwrap()
}

#[test]
fn server_attempt_deadline_never_exceeds_the_command_deadline() {
    let started = Instant::now();
    let command_deadline = started.checked_add(Duration::from_millis(50)).unwrap();
    assert_eq!(
        server_attempt_deadline_at(started, command_deadline, Duration::from_secs(1)),
        command_deadline
    );
    assert_eq!(
        server_attempt_deadline_at(started, command_deadline, Duration::from_millis(20)),
        started.checked_add(Duration::from_millis(20)).unwrap()
    );
    let endpoint_deadline = started.checked_add(Duration::from_millis(90)).unwrap();
    assert_eq!(
        endpoint_attempt_deadline(started, endpoint_deadline, 3),
        started.checked_add(Duration::from_millis(30)).unwrap()
    );
}

#[test]
fn expired_deadline_wins_without_polling_ready_io() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let (_cancellation, mut cancellation) = watch::channel(false);
    let polls = Arc::new(AtomicUsize::new(0));
    let future_polls = Arc::clone(&polls);
    let ready_io = std::future::poll_fn(move |_| {
        future_polls.fetch_add(1, Ordering::AcqRel);
        std::task::Poll::Ready(())
    });
    let deadline = Instant::now()
        .checked_sub(Duration::from_millis(1))
        .unwrap();

    let error = runtime
        .block_on(cancel_or_timeout(ready_io, deadline, &mut cancellation))
        .unwrap_err();
    assert_eq!(error, LookupFailure::DeadlineExceeded);
    assert_eq!(polls.load(Ordering::Acquire), 0);
}

#[test]
fn sticky_cancellation_precedes_an_already_expired_deadline() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let (cancellation, mut receiver) = watch::channel(false);
    cancellation.send(true).unwrap();
    let polls = Arc::new(AtomicUsize::new(0));
    let future_polls = Arc::clone(&polls);
    let ready_io = std::future::poll_fn(move |_| {
        future_polls.fetch_add(1, Ordering::AcqRel);
        std::task::Poll::Ready(())
    });
    let deadline = Instant::now()
        .checked_sub(Duration::from_millis(1))
        .unwrap();

    let error = runtime
        .block_on(cancel_or_timeout(ready_io, deadline, &mut receiver))
        .unwrap_err();
    assert_eq!(error, LookupFailure::Cancelled);
    assert_eq!(polls.load(Ordering::Acquire), 0);
}

// Keeping the complete fail-closed capability table together makes drift
// visible when the adapter grows another effective policy field.
#[test]
fn expired_cache_action_is_dropped_without_counting_an_insert() {
    let counters = Arc::new(SharedCounters::default());
    let mut owner = OwnerState::new(PreparedDnsPlan::inactive(), Arc::clone(&counters));
    let now = Instant::now();
    let expires = now.checked_sub(Duration::from_millis(1)).unwrap_or(now);
    let key = CacheKey {
        domain: "expired.test".into(),
        question: CacheQuestion::Address(QueryFamily::Ipv4),
        server: CacheServerIdentity::Literal {
            transport: PreparedDnsTransport::Classic,
            endpoint: "127.0.0.1:53".parse().unwrap(),
        },
        policy_id: 7,
        resolver_scope: None,
    };
    owner.apply_cache_actions(
        vec![CacheAction::Insert {
            key: key.clone(),
            addresses: vec!["192.0.2.12".parse().unwrap()],
            expires,
            metadata: FrontendDnsMetadata::default(),
        }],
        &counters,
    );
    assert!(owner.cache.peek(&key, Instant::now()).is_none());
    assert_eq!(counters.snapshot().cache_inserts(), 0);
}

#[test]
fn bootstrap_commit_evicts_only_old_generations_of_its_logical_server() {
    let plan = prepare_native_dns(
        r#"{
            "resolvers": [
                {"tag": "root", "type": "udp", "server": {"address": "192.0.2.53", "port": 53}},
                {
                    "tag": "upstream",
                    "type": "udp",
                    "server": {"address": "resolver.test", "port": 53},
                    "dial": {"domainResolver": "root"}
                }
            ],
            "final": "upstream"
        }"#,
    )
    .unwrap();
    let counters = Arc::new(SharedCounters::default());
    let mut owner = OwnerState::new(plan.clone(), Arc::clone(&counters));
    let endpoint = "127.0.0.1:53".parse().unwrap();
    let key = |server| CacheKey {
        domain: "partition.test".into(),
        question: CacheQuestion::Address(QueryFamily::Ipv4),
        server,
        policy_id: plan.servers[1].policy_id,
        resolver_scope: None,
    };
    let old = key(CacheServerIdentity::Domain {
        transport: PreparedDnsTransport::Classic,
        server_index: 1,
        endpoint,
        generation: EndpointGeneration(1),
        remote_binding: None,
    });
    let current = key(CacheServerIdentity::Domain {
        transport: PreparedDnsTransport::Classic,
        server_index: 1,
        endpoint,
        generation: EndpointGeneration(2),
        remote_binding: None,
    });
    let sibling = key(CacheServerIdentity::Domain {
        transport: PreparedDnsTransport::Classic,
        server_index: 0,
        endpoint,
        generation: EndpointGeneration(1),
        remote_binding: None,
    });
    let literal = key(CacheServerIdentity::Literal {
        transport: PreparedDnsTransport::Classic,
        endpoint,
    });
    let now = Instant::now();
    let expires = now.checked_add(Duration::from_mins(1)).unwrap();
    for cache_key in [&old, &current, &sibling, &literal] {
        assert!(Arc::make_mut(&mut owner.cache).insert(
            cache_key.clone(),
            vec!["192.0.2.100".parse().unwrap()],
            expires,
            now,
        ));
    }
    owner.apply_bootstrap_actions(
        vec![BootstrapCacheAction::Commit(BootstrapCacheCommit {
            server_index: 1,
            endpoints: Arc::from([endpoint]),
            expires: Some(expires),
            generation: EndpointGeneration(2),
            source: BootstrapSourceIdentity {
                index: 0,
                policy_id: plan.servers[0].policy_id,
                transport: plan.servers[0].transport,
                endpoint: plan.servers[0].address.literal().unwrap(),
                doh: None,
            },
            remote_binding: None,
            resolver_scope: None,
        })],
        &counters,
    );
    assert!(owner.cache.peek(&old, Instant::now()).is_none());
    assert!(owner.cache.peek(&current, Instant::now()).is_some());
    assert!(owner.cache.peek(&sibling, Instant::now()).is_some());
    assert!(owner.cache.peek(&literal, Instant::now()).is_some());
    let binding = owner
        .bootstrap_cache
        .peek(1, None, None, Instant::now())
        .unwrap();
    assert_eq!(binding.generation, EndpointGeneration(2));
    assert_eq!(binding.source.index, 0);
    assert_eq!(counters.snapshot().bootstrap_cache_inserts(), 1);
}

#[test]
fn bootstrap_endpoint_set_is_stably_deduplicated_and_bounded() {
    let mut addresses = (0..MAX_BOOTSTRAP_ADDRESSES)
        .map(|index| {
            IpAddr::V4(Ipv4Addr::new(
                198,
                18,
                u8::try_from(index / 256).unwrap(),
                u8::try_from(index % 256).unwrap(),
            ))
        })
        .collect::<Vec<_>>();
    addresses.push(addresses[0]);
    let endpoints = bootstrap_socket_endpoints(addresses.clone(), 5353).unwrap();
    assert_eq!(endpoints.len(), MAX_BOOTSTRAP_ADDRESSES);
    assert_eq!(endpoints[0], SocketAddr::new(addresses[0], 5353));

    addresses.push("198.18.1.1".parse().unwrap());
    assert_eq!(
        bootstrap_socket_endpoints(addresses, 5353).unwrap_err(),
        LookupFailure::BootstrapResourceLimit
    );
}

fn answer_response(query: &[u8], address: IpAddr, ttl: u32) -> Vec<u8> {
    let mut response = Vec::new();
    response.extend_from_slice(&query[..2]);
    response.extend_from_slice(&0x8180_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&query[12..]);
    response.extend_from_slice(&[0xc0, 0x0c]);
    let (record_type, octets) = match address {
        IpAddr::V4(address) => (1_u16, address.octets().to_vec()),
        IpAddr::V6(address) => (28_u16, address.octets().to_vec()),
    };
    response.extend_from_slice(&record_type.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&ttl.to_be_bytes());
    response.extend_from_slice(&u16::try_from(octets.len()).unwrap().to_be_bytes());
    response.extend_from_slice(&octets);
    response
}

fn answer_response_many(query: &[u8], addresses: &[IpAddr], ttl: u32) -> Vec<u8> {
    let mut response = Vec::new();
    response.extend_from_slice(&query[..2]);
    response.extend_from_slice(&0x8180_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&u16::try_from(addresses.len()).unwrap().to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&query[12..]);
    for address in addresses {
        response.extend_from_slice(&[0xc0, 0x0c]);
        let (record_type, octets) = match address {
            IpAddr::V4(address) => (1_u16, address.octets().to_vec()),
            IpAddr::V6(address) => (28_u16, address.octets().to_vec()),
        };
        response.extend_from_slice(&record_type.to_be_bytes());
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&ttl.to_be_bytes());
        response.extend_from_slice(&u16::try_from(octets.len()).unwrap().to_be_bytes());
        response.extend_from_slice(&octets);
    }
    response
}

fn append_ipv4_answer(response: &mut Vec<u8>, owner: &[u8], address: Ipv4Addr, ttl: u32) {
    response.extend_from_slice(owner);
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&ttl.to_be_bytes());
    response.extend_from_slice(&4_u16.to_be_bytes());
    response.extend_from_slice(&address.octets());
}

fn cname_answer_response(
    query: &[u8],
    target: &str,
    cname_ttl: u32,
    terminal: Ipv4Addr,
    address_ttl: u32,
    nonterminal: Option<Ipv4Addr>,
) -> Vec<u8> {
    let mut response = Vec::new();
    response.extend_from_slice(&query[..2]);
    response.extend_from_slice(&0x8180_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response
        .extend_from_slice(&u16::from(2_u8 + u8::from(nonterminal.is_some())).to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&query[12..]);

    let mut target_wire = Vec::new();
    encode_name(target, &mut target_wire).unwrap();
    response.extend_from_slice(&[0xc0, 0x0c]);
    response.extend_from_slice(&5_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&cname_ttl.to_be_bytes());
    response.extend_from_slice(&u16::try_from(target_wire.len()).unwrap().to_be_bytes());
    response.extend_from_slice(&target_wire);

    if let Some(address) = nonterminal {
        append_ipv4_answer(&mut response, &[0xc0, 0x0c], address, address_ttl);
    }
    append_ipv4_answer(&mut response, &target_wire, terminal, address_ttl);
    response
}

fn truncated_response(query: &[u8]) -> Vec<u8> {
    let mut response = Vec::new();
    response.extend_from_slice(&query[..2]);
    response.extend_from_slice(&0x8380_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&query[12..]);
    response
}

// TCP port 0 does not reserve the same UDP port. Keep both allocations
// alive before starting the fixture; a collision retries fixture setup
// only, never a DNS request or its original deadline.
fn bind_udp_tcp_fixture() -> std::io::Result<(TcpListener, StdUdpSocket, SocketAddr)> {
    bind_udp_tcp_fixture_with(StdUdpSocket::bind)
}

fn bind_udp_tcp_fixture_with(
    mut bind_udp: impl FnMut(SocketAddr) -> std::io::Result<StdUdpSocket>,
) -> std::io::Result<(TcpListener, StdUdpSocket, SocketAddr)> {
    const MAX_ATTEMPTS: usize = 2048;
    let mut rejected = Vec::new();
    for attempt in 0..MAX_ATTEMPTS {
        let tcp = TcpListener::bind("127.0.0.1:0")?;
        let address = tcp.local_addr()?;
        match bind_udp(address) {
            Ok(udp) => return Ok((tcp, udp, address)),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
                ) && attempt + 1 < MAX_ATTEMPTS =>
            {
                rejected.push(tcp);
            }
            Err(error) => return Err(error),
        }
    }
    unreachable!("the final setup attempt always returns its actual result")
}

#[test]
fn udp_tcp_fixture_reselects_a_colliding_udp_port_before_starting() {
    let mut occupied = None;
    let mut attempts = 0;
    let (tcp, udp, address) = bind_udp_tcp_fixture_with(|candidate| {
        attempts += 1;
        if occupied.is_none() {
            occupied = Some(StdUdpSocket::bind(candidate)?);
        }
        StdUdpSocket::bind(candidate)
    })
    .unwrap();
    assert!((2..=2048).contains(&attempts));
    assert_ne!(address, occupied.unwrap().local_addr().unwrap());
    assert_eq!(tcp.local_addr().unwrap(), address);
    assert_eq!(udp.local_addr().unwrap(), address);
}

fn spawn_udp_tc_tcp_fixture(tcp_answer: Option<(IpAddr, u32)>) -> (SocketAddr, JoinHandle<()>) {
    let (tcp, udp, address) = bind_udp_tcp_fixture().unwrap();
    tcp.set_nonblocking(true).unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let fixture = thread::spawn(move || {
        let mut udp_query = [0_u8; 512];
        let (length, peer) = udp.recv_from(&mut udp_query).unwrap();
        udp.send_to(&truncated_response(&udp_query[..length]), peer)
            .unwrap();
        let accept_deadline = Instant::now().checked_add(Duration::from_secs(2)).unwrap();
        let (mut stream, _) = loop {
            match tcp.accept() {
                Ok(connection) => break connection,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < accept_deadline);
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("TCP fixture accept failed: {error}"),
            }
        };
        // Winsock inherits the listener's nonblocking mode on accept.
        // The framed fixture below deliberately uses bounded blocking I/O.
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut framed_length = [0_u8; 2];
        stream.read_exact(&mut framed_length).unwrap();
        let mut query = vec![0_u8; usize::from(u16::from_be_bytes(framed_length))];
        stream.read_exact(&mut query).unwrap();
        assert_eq!(query.as_slice(), &udp_query[..length]);
        let Some((answer, ttl)) = tcp_answer else {
            return;
        };
        let response = answer_response(&query, answer, ttl);
        stream
            .write_all(&u16::try_from(response.len()).unwrap().to_be_bytes())
            .unwrap();
        stream.write_all(&response).unwrap();
    });
    (address, fixture)
}

#[test]
fn codec_accepts_families_and_rejects_mismatch_malformed_and_cycles() {
    for (family, address) in [
        (QueryFamily::Ipv4, "192.0.2.9".parse().unwrap()),
        (QueryFamily::Ipv6, "2001:db8::9".parse().unwrap()),
    ] {
        let query = build_dns_query("Example.Test.", family, 0x1234).unwrap();
        let response = answer_response(&query.bytes, address, 60);
        let parsed = parse_dns_response(&response, &query).unwrap();
        assert_eq!(parsed.addresses, vec![address]);
        assert_eq!(parsed.ttl, Duration::from_mins(1));
        let mut wrong_id = response.clone();
        wrong_id[1] ^= 1;
        assert_eq!(
            parse_dns_response(&wrong_id, &query).unwrap_err(),
            LookupFailure::MalformedResponse
        );
        let mut wrong_question = response.clone();
        let question_type = query.bytes.len() - 4;
        wrong_question[question_type + 1] ^= 1;
        assert_eq!(
            parse_dns_response(&wrong_question, &query).unwrap_err(),
            LookupFailure::MalformedResponse
        );
        assert_eq!(
            parse_dns_response(&response[..response.len() - 1], &query).unwrap_err(),
            LookupFailure::MalformedResponse
        );
    }
    assert_eq!(
        canonical_domain("https://resolver.test/dns-query").unwrap_err(),
        LookupFailure::InvalidDomain
    );
    assert_eq!(
        canonical_domain("example.test..").unwrap_err(),
        LookupFailure::InvalidDomain
    );
    let query = build_dns_query("example.test", QueryFamily::Ipv4, 9).unwrap();
    let mut response = answer_response(&query.bytes, "192.0.2.1".parse().unwrap(), 1);
    response[12] = 0xc0;
    response[13] = 0x0c;
    assert_eq!(
        parse_dns_response(&response, &query).unwrap_err(),
        LookupFailure::MalformedResponse
    );
}

#[test]
fn cname_chain_uses_terminal_owner_and_minimum_ttl() {
    let query = build_dns_query("alias.test", QueryFamily::Ipv4, 0x2233).unwrap();
    let terminal = Ipv4Addr::new(192, 0, 2, 31);
    let response = cname_answer_response(&query.bytes, "terminal.test", 30, terminal, 60, None);
    let parsed = parse_dns_response(&response, &query).unwrap();
    assert_eq!(parsed.addresses, vec![IpAddr::V4(terminal)]);
    assert_eq!(parsed.ttl, Duration::from_secs(30));

    let conflicting = cname_answer_response(
        &query.bytes,
        "terminal.test",
        30,
        terminal,
        60,
        Some(Ipv4Addr::new(192, 0, 2, 99)),
    );
    assert_eq!(
        parse_dns_response(&conflicting, &query).unwrap_err(),
        LookupFailure::MalformedResponse
    );
}

#[test]
fn cname_multihop_uses_chain_minimum_and_rejects_a_cycle() {
    let query = build_dns_query("first.test", QueryFamily::Ipv4, 0x2244).unwrap();
    let mut response = Vec::new();
    response.extend_from_slice(&query.bytes[..2]);
    response.extend_from_slice(&0x8180_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&3_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&query.bytes[12..]);
    let mut middle = Vec::new();
    let mut terminal = Vec::new();
    encode_name("middle.test", &mut middle).unwrap();
    encode_name("terminal.test", &mut terminal).unwrap();
    for (owner, target, ttl) in [
        (&[0xc0, 0x0c][..], middle.as_slice(), 30_u32),
        (middle.as_slice(), terminal.as_slice(), 20_u32),
    ] {
        response.extend_from_slice(owner);
        response.extend_from_slice(&5_u16.to_be_bytes());
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&ttl.to_be_bytes());
        response.extend_from_slice(&u16::try_from(target.len()).unwrap().to_be_bytes());
        response.extend_from_slice(target);
    }
    append_ipv4_answer(&mut response, &terminal, Ipv4Addr::new(192, 0, 2, 33), 60);
    let parsed = parse_dns_response(&response, &query).unwrap();
    assert_eq!(parsed.ttl, Duration::from_secs(20));

    let mut cyclic = response;
    cyclic[6..8].copy_from_slice(&3_u16.to_be_bytes());
    cyclic.truncate(cyclic.len() - (terminal.len() + 14));
    cyclic.extend_from_slice(&terminal);
    cyclic.extend_from_slice(&5_u16.to_be_bytes());
    cyclic.extend_from_slice(&1_u16.to_be_bytes());
    cyclic.extend_from_slice(&10_u32.to_be_bytes());
    cyclic.extend_from_slice(&2_u16.to_be_bytes());
    cyclic.extend_from_slice(&[0xc0, 0x0c]);
    assert_eq!(
        parse_dns_response(&cyclic, &query).unwrap_err(),
        LookupFailure::MalformedResponse
    );
}

#[test]
fn duplicate_terminal_address_keeps_the_shortest_ttl() {
    let query = build_dns_query("duplicate.test", QueryFamily::Ipv4, 0x3344).unwrap();
    let terminal = Ipv4Addr::new(192, 0, 2, 32);
    let mut response = answer_response(&query.bytes, IpAddr::V4(terminal), 60);
    response[6..8].copy_from_slice(&2_u16.to_be_bytes());
    append_ipv4_answer(&mut response, &[0xc0, 0x0c], terminal, 5);

    let parsed = parse_dns_response(&response, &query).unwrap();
    assert_eq!(parsed.addresses, vec![IpAddr::V4(terminal)]);
    assert_eq!(parsed.ttl, Duration::from_secs(5));
}

#[allow(
    dead_code,
    reason = "shared DNS test fixture retained after legacy test retirement"
)]
enum UdpBehavior {
    Answer {
        address: IpAddr,
        ttl: u32,
    },
    AnswerFamily {
        family: QueryFamily,
        address: IpAddr,
        ttl: u32,
    },
    AnswerFamilyMalformedOther {
        family: QueryFamily,
        address: IpAddr,
        ttl: u32,
    },
    AnswerByFamily {
        ipv4: Ipv4Addr,
        ipv6: Ipv6Addr,
        ttl: u32,
    },
    Answers {
        addresses: Vec<IpAddr>,
        ttl: u32,
    },
    AnswersByFamily {
        ipv4: Vec<Ipv4Addr>,
        ipv6: Vec<Ipv6Addr>,
        ttl: u32,
    },
    Sequence {
        addresses: Vec<IpAddr>,
        ttl: u32,
    },
    Malformed,
    Silent,
    DelayFirst {
        address: IpAddr,
        ttl: u32,
        delay: Duration,
    },
    DelayEvery {
        address: IpAddr,
        ttl: u32,
        delay: Duration,
    },
    WrongSourceThenAnswer {
        address: IpAddr,
        ttl: u32,
    },
    WrongIds {
        count: usize,
    },
}

#[allow(
    dead_code,
    reason = "shared DNS test fixture retained after legacy test retirement"
)]
struct UdpFixture {
    address: SocketAddr,
    requests: Arc<AtomicUsize>,
    responses: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

#[allow(
    dead_code,
    reason = "shared DNS test fixture retained after legacy test retirement"
)]
impl UdpFixture {
    fn spawn_at(bind_address: SocketAddr, behavior: UdpBehavior) -> Self {
        let socket = StdUdpSocket::bind(bind_address).unwrap();
        Self::spawn_with_socket(socket, behavior)
    }

    fn spawn(behavior: UdpBehavior) -> Self {
        let socket = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        Self::spawn_with_socket(socket, behavior)
    }

    #[allow(
        clippy::too_many_lines,
        reason = "linear UDP fixture loop keeps every test behavior wire response auditable"
    )]
    fn spawn_with_socket(socket: StdUdpSocket, behavior: UdpBehavior) -> Self {
        socket
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let address = socket.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let responses = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let requests_thread = Arc::clone(&requests);
        let responses_thread = Arc::clone(&responses);
        let stop_thread = Arc::clone(&stop);
        let join = thread::spawn(move || {
            let mut buffer = [0_u8; 512];
            while !stop_thread.load(Ordering::Acquire) {
                let Ok((length, peer)) = socket.recv_from(&mut buffer) else {
                    continue;
                };
                let request_index = requests_thread.fetch_add(1, Ordering::AcqRel);
                let query = &buffer[..length];
                match &behavior {
                    UdpBehavior::Answer { address, ttl } => {
                        if socket
                            .send_to(&answer_response(query, *address, *ttl), peer)
                            .is_ok()
                        {
                            responses_thread.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                    UdpBehavior::AnswerFamily {
                        family,
                        address,
                        ttl,
                    } => {
                        let question_type = query.len().saturating_sub(4);
                        if query
                            .get(question_type..question_type + 2)
                            .is_some_and(|bytes| bytes == family.qtype().to_be_bytes())
                            && socket
                                .send_to(&answer_response(query, *address, *ttl), peer)
                                .is_ok()
                        {
                            responses_thread.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                    UdpBehavior::AnswerFamilyMalformedOther {
                        family,
                        address,
                        ttl,
                    } => {
                        let question_type = query.len().saturating_sub(4);
                        let response = if query
                            .get(question_type..question_type + 2)
                            .is_some_and(|bytes| bytes == family.qtype().to_be_bytes())
                        {
                            answer_response(query, *address, *ttl)
                        } else {
                            query[..2].to_vec()
                        };
                        if socket.send_to(&response, peer).is_ok() {
                            responses_thread.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                    UdpBehavior::AnswerByFamily { ipv4, ipv6, ttl } => {
                        let question_type = query.len().saturating_sub(4);
                        let address = match query.get(question_type..question_type + 2) {
                            Some(bytes) if bytes == QueryFamily::Ipv4.qtype().to_be_bytes() => {
                                Some(IpAddr::V4(*ipv4))
                            }
                            Some(bytes) if bytes == QueryFamily::Ipv6.qtype().to_be_bytes() => {
                                Some(IpAddr::V6(*ipv6))
                            }
                            _ => None,
                        };
                        if let Some(address) = address
                            && socket
                                .send_to(&answer_response(query, address, *ttl), peer)
                                .is_ok()
                        {
                            responses_thread.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                    UdpBehavior::Answers { addresses, ttl } => {
                        if socket
                            .send_to(&answer_response_many(query, addresses, *ttl), peer)
                            .is_ok()
                        {
                            responses_thread.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                    UdpBehavior::AnswersByFamily { ipv4, ipv6, ttl } => {
                        let question_type = query.len().saturating_sub(4);
                        let addresses = match query.get(question_type..question_type + 2) {
                            Some(bytes) if bytes == QueryFamily::Ipv4.qtype().to_be_bytes() => {
                                ipv4.iter().copied().map(IpAddr::V4).collect::<Vec<_>>()
                            }
                            Some(bytes) if bytes == QueryFamily::Ipv6.qtype().to_be_bytes() => {
                                ipv6.iter().copied().map(IpAddr::V6).collect::<Vec<_>>()
                            }
                            _ => Vec::new(),
                        };
                        if !addresses.is_empty()
                            && socket
                                .send_to(&answer_response_many(query, &addresses, *ttl), peer)
                                .is_ok()
                        {
                            responses_thread.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                    UdpBehavior::Sequence { addresses, ttl } => {
                        if let Some(address) =
                            addresses.get(request_index.min(addresses.len().saturating_sub(1)))
                            && socket
                                .send_to(&answer_response(query, *address, *ttl), peer)
                                .is_ok()
                        {
                            responses_thread.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                    UdpBehavior::Malformed => {
                        if socket.send_to(&query[..2], peer).is_ok() {
                            responses_thread.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                    UdpBehavior::Silent => {}
                    UdpBehavior::DelayFirst {
                        address,
                        ttl,
                        delay,
                    } => {
                        if request_index == 0 {
                            thread::sleep(*delay);
                        }
                        if socket
                            .send_to(&answer_response(query, *address, *ttl), peer)
                            .is_ok()
                        {
                            responses_thread.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                    UdpBehavior::DelayEvery {
                        address,
                        ttl,
                        delay,
                    } => {
                        thread::sleep(*delay);
                        if socket
                            .send_to(&answer_response(query, *address, *ttl), peer)
                            .is_ok()
                        {
                            responses_thread.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                    UdpBehavior::WrongSourceThenAnswer { address, ttl } => {
                        let response = answer_response(query, *address, *ttl);
                        let rogue = StdUdpSocket::bind("127.0.0.1:0").unwrap();
                        let _ = rogue.send_to(&response, peer);
                        if socket.send_to(&response, peer).is_ok() {
                            responses_thread.fetch_add(1, Ordering::AcqRel);
                        }
                    }
                    UdpBehavior::WrongIds { count } => {
                        for offset in 0..*count {
                            let mut response =
                                answer_response(query, "192.0.2.44".parse().unwrap(), 60);
                            let id = u16::from_be_bytes([response[0], response[1]])
                                .wrapping_add(u16::try_from(offset + 1).unwrap());
                            response[..2].copy_from_slice(&id.to_be_bytes());
                            if socket.send_to(&response, peer).is_ok() {
                                responses_thread.fetch_add(1, Ordering::AcqRel);
                            }
                        }
                    }
                }
            }
        });
        Self {
            address,
            requests,
            responses,
            stop,
            join: Some(join),
        }
    }
}

impl Drop for UdpFixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(join) = self.join.take() {
            join.join().unwrap();
        }
        let rebound = StdUdpSocket::bind(self.address).unwrap();
        drop(rebound);
    }
}

#[allow(
    dead_code,
    reason = "shared DNS test fixture retained after legacy test retirement"
)]
#[derive(Clone)]
enum TcpBehavior {
    Answer {
        address: IpAddr,
        ttl: u32,
        fragmented: bool,
    },
    AnswerByFamily {
        ipv4: Ipv4Addr,
        ipv6: Ipv6Addr,
        ttl: u32,
    },
    AnswerFamily {
        family: QueryFamily,
        address: IpAddr,
        ttl: u32,
    },
    GateFirstAnswer {
        address: IpAddr,
        ttl: u32,
        claimed: Arc<AtomicBool>,
        entered: Arc<AtomicBool>,
        release: Arc<AtomicBool>,
    },
    Silent,
    CloseWithoutResponse,
    RawFrame {
        length: u16,
        body: Vec<u8>,
    },
    ShortPrefix,
    AnswerWithTrailingFrame {
        address: IpAddr,
    },
    WrongId {
        address: IpAddr,
    },
    WrongQuestion {
        address: IpAddr,
    },
    Truncated,
}

#[allow(
    dead_code,
    reason = "shared DNS test fixture retained after legacy test retirement"
)]
struct TcpFixture {
    address: SocketAddr,
    accepts: Arc<AtomicUsize>,
    responses: Arc<AtomicUsize>,
    queries: Arc<Mutex<Vec<Vec<u8>>>>,
    peer_closes: Arc<AtomicUsize>,
    forced_stops: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

#[allow(
    dead_code,
    reason = "shared DNS test fixture retained after legacy test retirement"
)]
impl TcpFixture {
    fn spawn(behavior: TcpBehavior) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        Self::spawn_with_listener(listener, behavior)
    }

    fn spawn_with_udp_sentinel(behavior: TcpBehavior) -> (Self, StdUdpSocket) {
        let (listener, udp_sentinel, _) = bind_udp_tcp_fixture().unwrap();
        udp_sentinel.set_nonblocking(true).unwrap();
        (Self::spawn_with_listener(listener, behavior), udp_sentinel)
    }

    #[allow(
        clippy::too_many_lines,
        reason = "linear TCP fixture loop keeps every test behavior wire response auditable"
    )]
    fn spawn_with_listener(listener: TcpListener, behavior: TcpBehavior) -> Self {
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let responses = Arc::new(AtomicUsize::new(0));
        let queries = Arc::new(Mutex::new(Vec::new()));
        let peer_closes = Arc::new(AtomicUsize::new(0));
        let forced_stops = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let accepts_thread = Arc::clone(&accepts);
        let responses_thread = Arc::clone(&responses);
        let queries_thread = Arc::clone(&queries);
        let peer_closes_thread = Arc::clone(&peer_closes);
        let forced_stops_thread = Arc::clone(&forced_stops);
        let stop_thread = Arc::clone(&stop);
        let join = thread::spawn(move || {
            let mut workers = Vec::new();
            while !stop_thread.load(Ordering::Acquire) {
                let (stream, _) = match listener.accept() {
                    Ok(connection) => connection,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(error) => panic!("configured TCP fixture accept failed: {error}"),
                };
                accepts_thread.fetch_add(1, Ordering::AcqRel);
                let behavior = behavior.clone();
                let responses_thread = Arc::clone(&responses_thread);
                let queries_thread = Arc::clone(&queries_thread);
                let peer_closes_thread = Arc::clone(&peer_closes_thread);
                let forced_stops_thread = Arc::clone(&forced_stops_thread);
                let stop_thread = Arc::clone(&stop_thread);
                workers.push(thread::spawn(move || {
                    let mut stream = stream;
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(1)))
                        .unwrap();
                    stream
                        .set_write_timeout(Some(Duration::from_secs(1)))
                        .unwrap();
                    let mut framed_length = [0_u8; 2];
                    if stream.read_exact(&mut framed_length).is_err() {
                        return;
                    }
                    let mut query = vec![0_u8; usize::from(u16::from_be_bytes(framed_length))];
                    if stream.read_exact(&mut query).is_err() {
                        return;
                    }
                    lock_recover(&queries_thread).push(query.clone());

                    let response = match &behavior {
                        TcpBehavior::Answer { address, ttl, .. } => {
                            Some(answer_response(&query, *address, *ttl))
                        }
                        TcpBehavior::AnswerByFamily { ipv4, ipv6, ttl } => {
                            let qtype = query.get(
                                query.len().saturating_sub(4)..query.len().saturating_sub(2),
                            );
                            match qtype {
                                Some(bytes)
                                    if bytes == QueryFamily::Ipv4.qtype().to_be_bytes() =>
                                {
                                    Some(answer_response(&query, IpAddr::V4(*ipv4), *ttl))
                                }
                                Some(bytes)
                                    if bytes == QueryFamily::Ipv6.qtype().to_be_bytes() =>
                                {
                                    Some(answer_response(&query, IpAddr::V6(*ipv6), *ttl))
                                }
                                _ => None,
                            }
                        }
                        TcpBehavior::AnswerFamily {
                            family,
                            address,
                            ttl,
                        } => {
                            let qtype = query.get(
                                query.len().saturating_sub(4)..query.len().saturating_sub(2),
                            );
                            qtype
                                .is_some_and(|bytes| bytes == family.qtype().to_be_bytes())
                                .then(|| answer_response(&query, *address, *ttl))
                        }
                        TcpBehavior::GateFirstAnswer {
                            address,
                            ttl,
                            claimed,
                            entered,
                            release,
                        } => {
                            if !claimed.swap(true, Ordering::AcqRel) {
                                entered.store(true, Ordering::Release);
                                while !release.load(Ordering::Acquire)
                                    && !stop_thread.load(Ordering::Acquire)
                                {
                                    thread::sleep(Duration::from_millis(5));
                                }
                            }
                            Some(answer_response(&query, *address, *ttl))
                        }
                        TcpBehavior::Silent => {
                            stream
                                .set_read_timeout(Some(Duration::from_millis(50)))
                                .unwrap();
                            let mut byte = [0_u8; 1];
                            loop {
                                match stream.read(&mut byte) {
                                    Ok(0) => {
                                        peer_closes_thread.fetch_add(1, Ordering::AcqRel);
                                        break;
                                    }
                                    Ok(_) => {}
                                    Err(error)
                                        if matches!(
                                            error.kind(),
                                            std::io::ErrorKind::WouldBlock
                                                | std::io::ErrorKind::TimedOut
                                        ) =>
                                    {
                                        if stop_thread.load(Ordering::Acquire) {
                                            forced_stops_thread.fetch_add(1, Ordering::AcqRel);
                                            break;
                                        }
                                    }
                                    Err(_) => {
                                        peer_closes_thread.fetch_add(1, Ordering::AcqRel);
                                        break;
                                    }
                                }
                            }
                            None
                        }
                        TcpBehavior::CloseWithoutResponse => None,
                        TcpBehavior::RawFrame { length, body } => {
                            responses_thread.fetch_add(1, Ordering::AcqRel);
                            if stream.write_all(&length.to_be_bytes()).is_err()
                                || stream.write_all(body).is_err()
                            {
                                responses_thread.fetch_sub(1, Ordering::AcqRel);
                            }
                            None
                        }
                        TcpBehavior::ShortPrefix => {
                            let _ = stream.write_all(&[0]);
                            None
                        }
                        TcpBehavior::AnswerWithTrailingFrame { address } => {
                            let response = answer_response(&query, *address, 60);
                            let prefix = u16::try_from(response.len()).unwrap().to_be_bytes();
                            if stream.write_all(&prefix).is_ok()
                                && stream.write_all(&response).is_ok()
                                && stream.write_all(&[0, 0]).is_ok()
                            {
                                responses_thread.fetch_add(1, Ordering::AcqRel);
                                // The client can close after reading the first valid frame.
                                if let Err(error) = stream.shutdown(Shutdown::Write) {
                                    assert_eq!(
                                        error.kind(),
                                        std::io::ErrorKind::NotConnected,
                                        "fixture write shutdown failed: {error}"
                                    );
                                }
                                let mut unexpected_uplink = Vec::new();
                                match stream.read_to_end(&mut unexpected_uplink) {
                                    Ok(_) if unexpected_uplink.is_empty() => {
                                        peer_closes_thread.fetch_add(1, Ordering::AcqRel);
                                    }
                                    Err(error)
                                        if !matches!(
                                            error.kind(),
                                            std::io::ErrorKind::WouldBlock
                                                | std::io::ErrorKind::TimedOut
                                        ) && unexpected_uplink.is_empty() =>
                                    {
                                        peer_closes_thread.fetch_add(1, Ordering::AcqRel);
                                    }
                                    _ => {}
                                }
                            }
                            None
                        }
                        TcpBehavior::WrongId { address } => {
                            let mut response = answer_response(&query, *address, 60);
                            response[1] ^= 1;
                            Some(response)
                        }
                        TcpBehavior::WrongQuestion { address } => {
                            let mut response = answer_response(&query, *address, 60);
                            let question_type = query.len() - 4;
                            response[question_type + 1] ^= 1;
                            Some(response)
                        }
                        TcpBehavior::Truncated => Some(truncated_response(&query)),
                    };
                    let Some(response) = response else {
                        return;
                    };
                    let prefix = u16::try_from(response.len()).unwrap().to_be_bytes();
                    responses_thread.fetch_add(1, Ordering::AcqRel);
                    let sent_ok = if matches!(
                        &behavior,
                        TcpBehavior::Answer {
                            fragmented: true,
                            ..
                        }
                    ) {
                        if stream.write_all(&prefix[..1]).is_err() {
                            false
                        } else {
                            thread::sleep(Duration::from_millis(5));
                            if stream.write_all(&prefix[1..]).is_err() {
                                false
                            } else {
                                let mut complete = true;
                                for chunk in response.chunks(3) {
                                    if stream.write_all(chunk).is_err() {
                                        complete = false;
                                        break;
                                    }
                                }
                                complete
                            }
                        }
                    } else {
                        stream.write_all(&prefix).is_ok()
                            && stream.write_all(&response).is_ok()
                    };
                    if !sent_ok {
                        responses_thread.fetch_sub(1, Ordering::AcqRel);
                    }
                }));
            }
            for worker in workers {
                worker.join().unwrap();
            }
        });
        Self {
            address,
            accepts,
            responses,
            queries,
            peer_closes,
            forced_stops,
            stop,
            join: Some(join),
        }
    }
}

impl Drop for TcpFixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let joined = self.join.take().map(JoinHandle::join);
        let rebound = TcpListener::bind(self.address);
        if !thread::panicking() {
            if let Some(result) = joined {
                result.unwrap();
            }
            drop(rebound.unwrap());
        }
    }
}

fn tcp_local_plan(server: SocketAddr, timeout_ms: u64, disable_cache: bool) -> PreparedDnsPlan {
    let timeout_secs = timeout_secs_from_ms(timeout_ms);
    prepare_native_dns(&format!(
        r#"{{
            "ipStrategy": "ipv4Only",
            "resolvers": [{{
                "tag": "tcp",
                "type": "tcp",
                "server": {{"address": "{}", "port": {}}},
                "retries": 0,
                "ipStrategy": "ipv4Only",
                "timeoutSecs": {timeout_secs},
                "disableCache": {disable_cache}
            }}],
            "final": "tcp"
        }}"#,
        server.ip(),
        server.port()
    ))
    .unwrap()
}

fn remote_binding_for_test(
    strategy: RemoteFreedomStrategy,
    outbound_index: usize,
    outbound_tag: &str,
) -> RemoteRouteBinding {
    RemoteRouteBinding {
        authority: "resolver.test".into(),
        port: 5353,
        protocol: RemoteDnsProtocol::Dns,
        literal_endpoint: None,
        routed_endpoint: None,
        matched_rule: true,
        rule_tag: Some("remote-domain".into()),
        outbound_index,
        outbound_tag: outbound_tag.into(),
        strategy,
    }
}

fn wait_for_atomic(counter: &AtomicUsize, expected: usize, context: &str) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while counter.load(Ordering::Acquire) < expected && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(counter.load(Ordering::Acquire), expected, "{context}");
}

fn wait_for_atomic_value(counter: &AtomicUsize, expected: usize, context: &str) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while counter.load(Ordering::Acquire) != expected && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(counter.load(Ordering::Acquire), expected, "{context}");
}

#[allow(
    dead_code,
    reason = "shared DNS test fixture retained after legacy test retirement"
)]
fn wait_for_flag(flag: &AtomicBool, context: &str) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while !flag.load(Ordering::Acquire) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(flag.load(Ordering::Acquire), "{context}");
}

#[allow(
    dead_code,
    reason = "shared DNS test fixture retained after legacy test retirement"
)]
#[derive(Clone, Copy)]
enum DohCertificateProfile {
    ValidIp,
    ValidDomain,
    WrongDnsSan,
    WrongDomainSan,
    ExpiredIp,
}

#[allow(
    dead_code,
    reason = "shared DNS test fixture retained after legacy test retirement"
)]
#[derive(Clone, Copy)]
enum DohAlpnProfile {
    H2,
    Http11,
    None,
}

#[allow(
    dead_code,
    reason = "shared DNS test fixture retained after legacy test retirement"
)]
#[derive(Clone)]
enum DohBehavior {
    Answer {
        address: IpAddr,
        ttl: u32,
    },
    AnswerByFamily {
        ipv4: Ipv4Addr,
        ipv6: Ipv6Addr,
        ttl: u32,
    },
    HoldIpv4AnswerIpv6 {
        ipv4: Ipv4Addr,
        ipv6: Ipv6Addr,
        ttl: u32,
    },
    HttpStatus(StatusCode),
    FirstHttpStatusThenAnswer {
        status: StatusCode,
        address: IpAddr,
        ttl: u32,
    },
    ResetFirstStreamThenAnswer {
        address: IpAddr,
        ttl: u32,
    },
    FirstConnectionGoAwayThenAnswer {
        address: IpAddr,
        ttl: u32,
    },
    FirstConnectionEofThenAnswer {
        address: IpAddr,
        ttl: u32,
    },
    MissingContentType,
    WrongContentType,
    DuplicateContentType,
    ContentEncoding,
    ContentLengthMismatch,
    OversizedBody,
    OversizedBodyWithoutLength,
    Truncated,
    NotAResponse {
        address: IpAddr,
    },
    ResponseCodeWrongQuestion {
        address: IpAddr,
    },
    WrongId {
        address: IpAddr,
    },
    WrongQuestion {
        address: IpAddr,
    },
    CloseDuringTlsHandshake,
    SilentTlsHandshake,
    SilentH2Settings,
    FirstSilentH2SettingsThenAnswer {
        address: IpAddr,
        ttl: u32,
    },
    SilentResponseBody,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct DohObservation {
    method: String,
    version: Version,
    authority: Option<String>,
    path_and_query: String,
    content_type: Option<String>,
    accept: Option<String>,
    accept_encoding: Option<String>,
    authorization: Option<String>,
    cookie: Option<String>,
    user_agent: Option<String>,
    content_length: Option<String>,
    body: Vec<u8>,
}

#[allow(
    dead_code,
    reason = "shared DNS test fixture retained after legacy test retirement"
)]
struct DohFixture {
    address: SocketAddr,
    roots: RootCertStore,
    ca_pem: String,
    accepts: Arc<AtomicUsize>,
    active_connections: Arc<AtomicUsize>,
    tls_handshakes: Arc<AtomicUsize>,
    sni_seen: Arc<AtomicBool>,
    sni_names: Arc<Mutex<Vec<Option<String>>>>,
    accept_waits: Arc<AtomicUsize>,
    streams: Arc<AtomicUsize>,
    requests: Arc<AtomicUsize>,
    peer_closes: Arc<AtomicUsize>,
    stream_resets: Arc<AtomicUsize>,
    observations: Arc<Mutex<Vec<DohObservation>>>,
    failures: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

#[derive(Clone)]
struct DohServeState {
    active_connections: Arc<AtomicUsize>,
    tls_handshakes: Arc<AtomicUsize>,
    sni_seen: Arc<AtomicBool>,
    sni_names: Arc<Mutex<Vec<Option<String>>>>,
    accept_waits: Arc<AtomicUsize>,
    streams: Arc<AtomicUsize>,
    requests: Arc<AtomicUsize>,
    peer_closes: Arc<AtomicUsize>,
    stream_resets: Arc<AtomicUsize>,
    observations: Arc<Mutex<Vec<DohObservation>>>,
    stop: Arc<AtomicBool>,
}

#[allow(
    dead_code,
    reason = "shared DNS test fixture retained after legacy test retirement"
)]
impl DohFixture {
    fn spawn(behavior: DohBehavior) -> Self {
        Self::spawn_with_profile(behavior, DohCertificateProfile::ValidIp, DohAlpnProfile::H2)
    }

    fn spawn_domain(behavior: DohBehavior) -> Self {
        Self::spawn_with_profile(
            behavior,
            DohCertificateProfile::ValidDomain,
            DohAlpnProfile::H2,
        )
    }

    fn spawn_domain_on_all_ipv4_loopback(behavior: DohBehavior) -> Self {
        Self::spawn_with_profile_at(
            "0.0.0.0:0".parse().unwrap(),
            behavior,
            DohCertificateProfile::ValidDomain,
            DohAlpnProfile::H2,
        )
    }

    fn spawn_with_profile(
        behavior: DohBehavior,
        certificate_profile: DohCertificateProfile,
        alpn_profile: DohAlpnProfile,
    ) -> Self {
        Self::spawn_with_profile_at(
            "127.0.0.1:0".parse().unwrap(),
            behavior,
            certificate_profile,
            alpn_profile,
        )
    }

    #[allow(
        clippy::too_many_lines,
        reason = "linear DoH fixture loop keeps every test certificate, ALPN, and wire response behavior auditable"
    )]
    fn spawn_with_profile_at(
        bind_address: SocketAddr,
        behavior: DohBehavior,
        certificate_profile: DohCertificateProfile,
        alpn_profile: DohAlpnProfile,
    ) -> Self {
        let listener = TcpListener::bind(bind_address).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let (server_config, roots, ca_pem) = doh_test_tls_config(certificate_profile, alpn_profile);
        let accepts = Arc::new(AtomicUsize::new(0));
        let active_connections = Arc::new(AtomicUsize::new(0));
        let tls_handshakes = Arc::new(AtomicUsize::new(0));
        let sni_seen = Arc::new(AtomicBool::new(false));
        let sni_names = Arc::new(Mutex::new(Vec::new()));
        let accept_waits = Arc::new(AtomicUsize::new(0));
        let streams = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(AtomicUsize::new(0));
        let peer_closes = Arc::new(AtomicUsize::new(0));
        let stream_resets = Arc::new(AtomicUsize::new(0));
        let observations = Arc::new(Mutex::new(Vec::new()));
        let failures = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let accepts_thread = Arc::clone(&accepts);
        let failures_thread = Arc::clone(&failures);
        let stop_thread = Arc::clone(&stop);
        let serve_state = DohServeState {
            active_connections: Arc::clone(&active_connections),
            tls_handshakes: Arc::clone(&tls_handshakes),
            sni_seen: Arc::clone(&sni_seen),
            sni_names: Arc::clone(&sni_names),
            accept_waits: Arc::clone(&accept_waits),
            streams: Arc::clone(&streams),
            requests: Arc::clone(&requests),
            peer_closes: Arc::clone(&peer_closes),
            stream_resets: Arc::clone(&stream_resets),
            observations: Arc::clone(&observations),
            stop: Arc::clone(&stop),
        };
        let (ready, ready_receiver) = std_mpsc::sync_channel(1);
        let join = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = TokioTcpListener::from_std(listener).unwrap();
                ready.send(()).unwrap();
                let mut workers = JoinSet::new();
                loop {
                    if stop_thread.load(Ordering::Acquire) {
                        break;
                    }
                    tokio::select! {
                        accepted = listener.accept() => {
                            match accepted {
                                Ok((socket, _)) => {
                                    let connection_number =
                                        accepts_thread.fetch_add(1, Ordering::AcqRel) + 1;
                                    serve_state
                                        .active_connections
                                        .fetch_add(1, Ordering::AcqRel);
                                    workers.spawn(serve_doh_connection(
                                        socket,
                                        Arc::clone(&server_config),
                                        behavior.clone(),
                                        connection_number,
                                        serve_state.clone(),
                                    ));
                                }
                                Err(error) => {
                                    lock_recover(&failures_thread).push(format!(
                                        "DoH fixture accept failed: {error}"
                                    ));
                                    break;
                                }
                            }
                        }
                        finished = workers.join_next(), if !workers.is_empty() => {
                            if let Some(Err(error)) = finished
                                && !error.is_cancelled()
                            {
                                lock_recover(&failures_thread).push(format!(
                                    "DoH fixture worker failed: {error}"
                                ));
                            }
                        }
                        () = tokio::time::sleep(Duration::from_millis(10)) => {}
                    }
                }
                workers.abort_all();
                while let Some(result) = workers.join_next().await {
                    if let Err(error) = result
                        && !error.is_cancelled()
                    {
                        lock_recover(&failures_thread).push(format!(
                            "DoH fixture worker failed during shutdown: {error}"
                        ));
                    }
                }
            });
        });
        ready_receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("DoH fixture runtime did not start within its bound");
        Self {
            address,
            roots,
            ca_pem,
            accepts,
            active_connections,
            tls_handshakes,
            sni_seen,
            sni_names,
            accept_waits,
            streams,
            requests,
            peer_closes,
            stream_resets,
            observations,
            failures,
            stop,
            join: Some(join),
        }
    }

    fn endpoint_url(&self, suffix: &str) -> String {
        format!("https://{}{suffix}", self.address)
    }

    fn domain_endpoint_url(&self, suffix: &str) -> String {
        format!("https://resolver.test:{}{suffix}", self.address.port())
    }

    fn pool(&self, trust_identity: u64) -> ConfiguredDohPool {
        ConfiguredDohPool::test_roots(self.roots.clone(), trust_identity).unwrap()
    }

    fn pool_with_network(
        &self,
        trust_identity: u64,
        platform: crate::PlatformNetwork,
        network_cancellation: CancellationToken,
    ) -> ConfiguredDohPool {
        ConfiguredDohPool::test_roots_with_network(
            self.roots.clone(),
            trust_identity,
            platform,
            network_cancellation,
        )
        .unwrap()
    }

    fn assert_healthy(&self) {
        assert!(
            lock_recover(&self.failures).is_empty(),
            "DoH fixture failures: {:?}",
            lock_recover(&self.failures)
        );
    }
}

struct ActiveDohConnection(Arc<AtomicUsize>);

impl Drop for ActiveDohConnection {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Drop for DohFixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(join) = self.join.take()
            && !thread::panicking()
        {
            join.join().unwrap();
            self.assert_healthy();
        }
    }
}

fn doh_test_tls_config(
    certificate_profile: DohCertificateProfile,
    alpn_profile: DohAlpnProfile,
) -> (Arc<ServerConfig>, RootCertStore, String) {
    let mut ca_parameters = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_parameters.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca = CertifiedIssuer::self_signed(ca_parameters, ca_key).unwrap();
    let ca_b64 = <base64ct::Base64 as base64ct::Encoding>::encode_string(ca.der().as_ref());
    let ca_pem = format!("-----BEGIN CERTIFICATE-----\n{ca_b64}\n-----END CERTIFICATE-----\n");

    let names = match certificate_profile {
        DohCertificateProfile::ValidIp | DohCertificateProfile::ExpiredIp => {
            vec!["127.0.0.1".to_owned()]
        }
        DohCertificateProfile::ValidDomain | DohCertificateProfile::WrongDnsSan => {
            vec!["resolver.test".to_owned()]
        }
        DohCertificateProfile::WrongDomainSan => vec!["wrong.test".to_owned()],
    };
    let mut leaf_parameters = CertificateParams::new(names).unwrap();
    leaf_parameters.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    if matches!(certificate_profile, DohCertificateProfile::ExpiredIp) {
        leaf_parameters.not_before = date_time_ymd(2010, 1, 1);
        leaf_parameters.not_after = date_time_ymd(2011, 1, 1);
    }
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = leaf_parameters.signed_by(&leaf_key, &ca).unwrap();
    let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    let mut server_config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![leaf.der().clone()], private_key)
    .unwrap();
    server_config.alpn_protocols = match alpn_profile {
        DohAlpnProfile::H2 => vec![b"h2".to_vec()],
        DohAlpnProfile::Http11 => vec![b"http/1.1".to_vec()],
        DohAlpnProfile::None => Vec::new(),
    };
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    (Arc::new(server_config), roots, ca_pem)
}

async fn establish_doh_h2(
    socket: TokioTcpStream,
    server_config: Arc<ServerConfig>,
    behavior: &DohBehavior,
    connection_number: usize,
    state: &DohServeState,
) -> Option<h2::server::Connection<RustlsAsyncStream<ServerConnection>, Bytes>> {
    if matches!(behavior, DohBehavior::CloseDuringTlsHandshake) {
        state.peer_closes.fetch_add(1, Ordering::AcqRel);
        return None;
    }
    if matches!(behavior, DohBehavior::SilentTlsHandshake) {
        drain_until_closed(socket, &state.peer_closes, &state.stop).await;
        return None;
    }
    let connection = ServerConnection::new(server_config).unwrap();
    let mut tls = RustlsAsyncStream::from_server(socket, connection);
    if tls.complete_server_handshake().await.is_err() {
        return None;
    }
    state.tls_handshakes.fetch_add(1, Ordering::AcqRel);
    let requested_server_name = tls.requested_server_name().map(str::to_owned);
    lock_recover(&state.sni_names).push(requested_server_name.clone());
    if requested_server_name.is_some() {
        state.sni_seen.store(true, Ordering::Release);
    }
    if matches!(behavior, DohBehavior::SilentH2Settings)
        || matches!(
            behavior,
            DohBehavior::FirstSilentH2SettingsThenAnswer { .. }
                if connection_number == 1
        )
    {
        drain_until_closed(tls, &state.peer_closes, &state.stop).await;
        return None;
    }
    if tls.negotiated_server_alpn() != Some(b"h2".as_slice()) {
        drain_until_closed(tls, &state.peer_closes, &state.stop).await;
        return None;
    }
    let mut builder = h2::server::Builder::new();
    builder.max_header_list_size(16 * 1_024);
    let Ok(connection) = builder.handshake::<_, Bytes>(tls).await else {
        state.peer_closes.fetch_add(1, Ordering::AcqRel);
        return None;
    };
    Some(connection)
}

async fn serve_doh_connection(
    socket: TokioTcpStream,
    server_config: Arc<ServerConfig>,
    behavior: DohBehavior,
    connection_number: usize,
    state: DohServeState,
) {
    let _active_connection = ActiveDohConnection(Arc::clone(&state.active_connections));
    let behavior = match behavior {
        DohBehavior::FirstConnectionGoAwayThenAnswer { address, ttl }
        | DohBehavior::FirstConnectionEofThenAnswer { address, ttl }
            if connection_number > 1 =>
        {
            DohBehavior::Answer { address, ttl }
        }
        behavior => behavior,
    };
    let Some(mut connection) =
        establish_doh_h2(socket, server_config, &behavior, connection_number, &state).await
    else {
        return;
    };
    let mut stream_workers = JoinSet::new();
    loop {
        state.accept_waits.fetch_add(1, Ordering::AcqRel);
        tokio::select! {
            accepted = connection.accept() => {
                let Some(Ok((request, respond))) = accepted else {
                    state.peer_closes.fetch_add(1, Ordering::AcqRel);
                    stream_workers.abort_all();
                    while stream_workers.join_next().await.is_some() {}
                    return;
                };
                state.streams.fetch_add(1, Ordering::AcqRel);
                if connection_number == 1
                    && matches!(behavior, DohBehavior::FirstConnectionEofThenAnswer { .. })
                {
                    state.peer_closes.fetch_add(1, Ordering::AcqRel);
                    stream_workers.abort_all();
                    while stream_workers.join_next().await.is_some() {}
                    return;
                }
                if connection_number == 1
                    && matches!(behavior, DohBehavior::FirstConnectionGoAwayThenAnswer { .. })
                {
                    let mut request_body = request.into_body();
                    loop {
                        let chunk = tokio::select! {
                            data = request_body.data() => data,
                            _ = std::future::poll_fn(|context| {
                                connection.poll_closed(context)
                            }) => None,
                            () = wait_for_stop(&state.stop) => None,
                        };
                        let Some(Ok(chunk)) = chunk else {
                            break;
                        };
                        if request_body
                            .flow_control()
                            .release_capacity(chunk.len())
                            .is_err()
                        {
                            break;
                        }
                    }
                    state.requests.fetch_add(1, Ordering::AcqRel);
                    connection.abrupt_shutdown(h2::Reason::INTERNAL_ERROR);
                    drop(respond);
                    tokio::select! {
                        _ = std::future::poll_fn(|context| connection.poll_closed(context)) => {}
                        () = wait_for_stop(&state.stop) => {}
                    }
                    state.peer_closes.fetch_add(1, Ordering::AcqRel);
                    stream_workers.abort_all();
                    while stream_workers.join_next().await.is_some() {}
                    return;
                }
                spawn_doh_stream_worker(
                    &mut stream_workers,
                    request,
                    respond,
                    &behavior,
                    &state,
                );
            }
            finished = stream_workers.join_next(), if !stream_workers.is_empty() => {
                if let Some(Err(error)) = finished
                    && !error.is_cancelled()
                {
                    panic!("DoH fixture stream worker failed: {error}");
                }
            }
            () = wait_for_stop(&state.stop) => {
                stream_workers.abort_all();
                while stream_workers.join_next().await.is_some() {}
                return;
            }
        }
    }
}

fn spawn_doh_stream_worker(
    workers: &mut JoinSet<()>,
    request: Request<h2::RecvStream>,
    respond: h2::server::SendResponse<Bytes>,
    behavior: &DohBehavior,
    state: &DohServeState,
) {
    let behavior = behavior.clone();
    let requests = Arc::clone(&state.requests);
    let stream_resets = Arc::clone(&state.stream_resets);
    let observations = Arc::clone(&state.observations);
    let stop = Arc::clone(&state.stop);
    workers.spawn(async move {
        let pending_stream =
            serve_doh_request(request, respond, &behavior, &requests, &observations).await;
        let Some(mut pending_stream) = pending_stream else {
            return;
        };
        tokio::select! {
            reset = std::future::poll_fn(|context| {
                pending_stream.poll_reset(context)
            }) => {
                if reset.is_ok() {
                    stream_resets.fetch_add(1, Ordering::AcqRel);
                }
            }
            () = wait_for_stop(&stop) => {}
        }
    });
}

async fn drain_until_closed<T>(mut stream: T, peer_closes: &AtomicUsize, stop: &AtomicBool)
where
    T: tokio::io::AsyncRead + Unpin,
{
    let mut byte = [0_u8; 1];
    loop {
        tokio::select! {
            read = stream.read(&mut byte) => {
                if !matches!(read, Ok(1)) {
                    peer_closes.fetch_add(1, Ordering::AcqRel);
                    return;
                }
            }
            () = tokio::time::sleep(Duration::from_millis(10)) => {
                if stop.load(Ordering::Acquire) {
                    return;
                }
            }
        }
    }
}

struct DohFixtureResponse {
    status: StatusCode,
    content_type: Option<&'static str>,
    duplicate_content_type: bool,
    content_encoding: Option<&'static str>,
    declared_length: Option<usize>,
    omit_content_length: bool,
    body: Vec<u8>,
}

impl DohFixtureResponse {
    fn dns_message() -> Self {
        Self {
            status: StatusCode::OK,
            content_type: Some("application/dns-message"),
            duplicate_content_type: false,
            content_encoding: None,
            declared_length: None,
            omit_content_length: false,
            body: Vec::new(),
        }
    }
}

fn build_doh_fixture_response(
    behavior: &DohBehavior,
    request_number: usize,
    request_body: &[u8],
) -> Option<DohFixtureResponse> {
    let mut response = DohFixtureResponse::dns_message();
    response.body =
        doh_fixture_response_body(behavior, request_number, request_body, &mut response)?;
    Some(response)
}

fn doh_fixture_response_body(
    behavior: &DohBehavior,
    request_number: usize,
    request_body: &[u8],
    response: &mut DohFixtureResponse,
) -> Option<Vec<u8>> {
    Some(match behavior {
        DohBehavior::Answer { address, ttl } => answer_response(request_body, *address, *ttl),
        DohBehavior::AnswerByFamily { ipv4, ipv6, ttl }
        | DohBehavior::HoldIpv4AnswerIpv6 { ipv4, ipv6, ttl } => {
            answer_by_family_response(request_body, *ipv4, *ipv6, *ttl)
        }
        DohBehavior::HttpStatus(value) => {
            response.status = *value;
            answer_response(request_body, "192.0.2.250".parse().unwrap(), 60)
        }
        DohBehavior::FirstHttpStatusThenAnswer {
            status,
            address,
            ttl,
        } => {
            if request_number == 1 {
                response.status = *status;
            }
            answer_response(request_body, *address, *ttl)
        }
        DohBehavior::ResetFirstStreamThenAnswer { address, ttl }
        | DohBehavior::FirstConnectionGoAwayThenAnswer { address, ttl }
        | DohBehavior::FirstConnectionEofThenAnswer { address, ttl }
        | DohBehavior::FirstSilentH2SettingsThenAnswer { address, ttl } => {
            answer_response(request_body, *address, *ttl)
        }
        DohBehavior::MissingContentType => {
            response.content_type = None;
            answer_response(request_body, "192.0.2.247".parse().unwrap(), 60)
        }
        DohBehavior::WrongContentType => {
            response.content_type = Some("application/octet-stream");
            answer_response(request_body, "192.0.2.248".parse().unwrap(), 60)
        }
        DohBehavior::DuplicateContentType => {
            response.duplicate_content_type = true;
            answer_response(request_body, "192.0.2.249".parse().unwrap(), 60)
        }
        DohBehavior::ContentEncoding => {
            response.content_encoding = Some("gzip");
            answer_response(request_body, "192.0.2.251".parse().unwrap(), 60)
        }
        DohBehavior::ContentLengthMismatch => {
            let body = answer_response(request_body, "192.0.2.252".parse().unwrap(), 60);
            response.declared_length = body.len().checked_add(1);
            body
        }
        DohBehavior::OversizedBody => vec![0_u8; usize::from(u16::MAX) + 1],
        DohBehavior::OversizedBodyWithoutLength => {
            response.omit_content_length = true;
            vec![0_u8; usize::from(u16::MAX) + 1]
        }
        DohBehavior::Truncated => truncated_response(request_body),
        DohBehavior::NotAResponse { address } => {
            let mut body = answer_response(request_body, *address, 60);
            body[2] &= !0x80;
            body
        }
        DohBehavior::ResponseCodeWrongQuestion { address } => {
            let mut body = answer_response(request_body, *address, 60);
            body[3] |= 2;
            let question_type = request_body.len() - 4;
            body[question_type + 1] ^= 1;
            body
        }
        DohBehavior::WrongId { address } => {
            let mut body = answer_response(request_body, *address, 60);
            body[1] ^= 1;
            body
        }
        DohBehavior::WrongQuestion { address } => {
            let mut body = answer_response(request_body, *address, 60);
            let question_type = request_body.len() - 4;
            body[question_type + 1] ^= 1;
            body
        }
        DohBehavior::SilentResponseBody => Vec::new(),
        DohBehavior::CloseDuringTlsHandshake
        | DohBehavior::SilentTlsHandshake
        | DohBehavior::SilentH2Settings => return None,
    })
}

async fn serve_doh_request(
    request: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    behavior: &DohBehavior,
    requests: &AtomicUsize,
    observations: &Mutex<Vec<DohObservation>>,
) -> Option<h2::SendStream<Bytes>> {
    let (parts, mut body) = request.into_parts();
    let mut request_body = Vec::new();
    while let Some(chunk) = body.data().await {
        let Ok(chunk) = chunk else {
            return None;
        };
        let chunk_length = chunk.len();
        request_body.extend_from_slice(&chunk);
        if body.flow_control().release_capacity(chunk_length).is_err() {
            return None;
        }
    }
    let request_number = requests.fetch_add(1, Ordering::AcqRel) + 1;
    lock_recover(observations).push(DohObservation {
        method: parts.method.as_str().to_owned(),
        version: parts.version,
        authority: parts.uri.authority().map(ToString::to_string),
        path_and_query: parts
            .uri
            .path_and_query()
            .map_or_else(|| "/".to_owned(), ToString::to_string),
        content_type: header_text(&parts.headers, http::header::CONTENT_TYPE),
        accept: header_text(&parts.headers, http::header::ACCEPT),
        accept_encoding: header_text(&parts.headers, http::header::ACCEPT_ENCODING),
        authorization: header_text(&parts.headers, http::header::AUTHORIZATION),
        cookie: header_text(&parts.headers, http::header::COOKIE),
        user_agent: header_text(&parts.headers, http::header::USER_AGENT),
        content_length: header_text(&parts.headers, http::header::CONTENT_LENGTH),
        body: request_body.clone(),
    });
    if matches!(
        behavior,
        DohBehavior::ResetFirstStreamThenAnswer { .. } if request_number == 1
    ) {
        respond.send_reset(h2::Reason::CANCEL);
        return None;
    }

    let response = build_doh_fixture_response(behavior, request_number, &request_body)?;
    let mut response_builder = Response::builder().status(response.status);
    if !response.omit_content_length {
        response_builder = response_builder.header(
            http::header::CONTENT_LENGTH,
            response.declared_length.unwrap_or(response.body.len()),
        );
    }
    if let Some(content_type) = response.content_type {
        response_builder = response_builder.header(http::header::CONTENT_TYPE, content_type);
    }
    if let Some(content_encoding) = response.content_encoding {
        response_builder =
            response_builder.header(http::header::CONTENT_ENCODING, content_encoding);
    }
    let mut headers = response_builder.body(()).unwrap();
    if response.duplicate_content_type {
        headers.headers_mut().append(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/dns-message"),
        );
    }
    let Ok(mut stream) = respond.send_response(headers, false) else {
        return None;
    };
    if matches!(behavior, DohBehavior::SilentResponseBody)
        || matches!(
            behavior,
            DohBehavior::HoldIpv4AnswerIpv6 { .. }
                if doh_question_type(&request_body) == Some(QueryFamily::Ipv4.qtype())
        )
    {
        return Some(stream);
    }
    send_fixture_body(&mut stream, &response.body).await;
    None
}

async fn send_fixture_body(stream: &mut h2::SendStream<Bytes>, body: &[u8]) {
    if body.is_empty() {
        let _ = stream.send_data(Bytes::new(), true);
        return;
    }
    let mut offset = 0;
    while offset < body.len() {
        let wanted = (body.len() - offset).min(16 * 1_024);
        let capacity = if stream.capacity() == 0 {
            stream.reserve_capacity(wanted);
            loop {
                match std::future::poll_fn(|context| stream.poll_capacity(context)).await {
                    Some(Ok(0)) => {}
                    Some(Ok(capacity)) => break capacity.min(wanted),
                    Some(Err(_)) | None => return,
                }
            }
        } else {
            stream.capacity().min(wanted)
        };
        let end = offset + capacity == body.len();
        let data = Bytes::copy_from_slice(&body[offset..offset + capacity]);
        if stream.send_data(data, end).is_err() {
            return;
        }
        offset += capacity;
    }
}

async fn wait_for_stop(stop: &AtomicBool) {
    while !stop.load(Ordering::Acquire) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn header_text(headers: &http::HeaderMap, name: http::header::HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned)
}

fn doh_question_type(query: &[u8]) -> Option<u16> {
    let offset = query.len().checked_sub(4)?;
    query
        .get(offset..offset + 2)?
        .try_into()
        .ok()
        .map(u16::from_be_bytes)
}

fn assert_doh_answer(body: &[u8], query: &DnsQuery, expected: IpAddr) {
    assert_eq!(
        parse_dns_response_bounded(body, query, MAX_DOH_RESPONSE_BYTES)
            .unwrap()
            .addresses,
        vec![expected]
    );
}

fn answer_by_family_response(
    query: &[u8],
    ipv4: Ipv4Addr,
    ipv6: Ipv6Addr,
    ttl: u32,
) -> Vec<u8> {
    let address = match doh_question_type(query) {
        Some(value) if value == QueryFamily::Ipv6.qtype() => IpAddr::V6(ipv6),
        _ => IpAddr::V4(ipv4),
    };
    answer_response(query, address, ttl)
}

fn wait_for_tcp_queries(fixture: &TcpFixture, expected: usize) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while lock_recover(&fixture.queries).len() < expected && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        lock_recover(&fixture.queries).len(),
        expected,
        "configured TCP fixture did not receive every framed query"
    );
}

fn lookup_v4(
    parts: &ConfiguredNetworkParts,
    domain: &str,
) -> Result<Vec<IpAddr>, ResolveError> {
    parts
        .resolver
        .lookup(&DomainName::new(domain).unwrap(), ResolveQuery::IPV4)
}

fn pause_next_publication(
    parts: &ConfiguredNetworkParts,
) -> (std_mpsc::Receiver<()>, std_mpsc::SyncSender<()>) {
    let (reached, reached_receiver) = std_mpsc::sync_channel(1);
    let (release, release_receiver) = std_mpsc::sync_channel(1);
    *lock_recover(&parts.resolver.shared.publication_test_hook) =
        Some(Arc::new(PublicationTestHook {
            reached,
            release: Mutex::new(release_receiver),
        }));
    (reached_receiver, release)
}

#[test]
fn dropped_doh_establishment_releases_exact_slot_and_aborts_driver() {
    let answer = "192.0.2.96".parse().unwrap();
    let fixture = DohFixture::spawn(DohBehavior::FirstSilentH2SettingsThenAnswer {
        address: answer,
        ttl: 60,
    });
    let endpoint = prepare_doh_endpoint(&fixture.endpoint_url("/dns-query"), 0).unwrap();
    let pool = DohConnectionPool::<u64>::test_roots(fixture.roots.clone(), 40).unwrap();
    let query = build_dns_query("reservation.doh.test", QueryFamily::Ipv4, 0).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let result = runtime.block_on(async {
        let first_pool = pool.clone();
        let first_endpoint = endpoint.clone();
        let first_query = query.bytes.clone();
        let routed_endpoint = fixture.address;
        let first = tokio::spawn(async move {
            let (_cancellation_sender, cancellation) = watch::channel(false);
            Box::pin(first_pool.query(
                7,
                &first_endpoint,
                routed_endpoint,
                &first_query,
                Instant::now() + Duration::from_secs(5),
                cancellation,
            ))
            .await
        });
        let accept_deadline = Instant::now() + Duration::from_secs(4);
        while fixture.accepts.load(Ordering::Acquire) < 1 && Instant::now() < accept_deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            fixture.accepts.load(Ordering::Acquire) != 0 || !first.is_finished(),
            "first dropped-establishment query completed before connect: {:?}",
            first.await
        );
        assert_eq!(fixture.accepts.load(Ordering::Acquire), 1);
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());

        let (_cancellation_sender, cancellation) = watch::channel(false);
        let result = Box::pin(pool.query(
            7,
            &endpoint,
            fixture.address,
            &query.bytes,
            Instant::now() + Duration::from_secs(2),
            cancellation,
        ))
        .await;
        pool.shutdown().await;
        result
    });

    let result = result.unwrap();
    let parsed =
        parse_dns_response_bounded(&result.body, &query, MAX_DOH_RESPONSE_BYTES).unwrap();
    assert_eq!(parsed.addresses, vec![answer]);
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 2);
    assert_eq!(fixture.requests.load(Ordering::Acquire), 1);
    wait_for_atomic_value(
        &fixture.active_connections,
        0,
        "dropped DoH establishment left an active socket or H2 server task",
    );
    assert!(
        fixture.peer_closes.load(Ordering::Acquire) >= 1,
        "the dropped DoH generation must close at the peer"
    );
}

#[test]
fn passive_doh_retirement_survives_replacement_failure_as_generation_evidence() {
    let answer = "192.0.2.102".parse().unwrap();
    let fixture = DohFixture::spawn(DohBehavior::Answer {
        address: answer,
        ttl: 60,
    });
    let routed_endpoint = fixture.address;
    let endpoint = prepare_doh_endpoint(&fixture.endpoint_url("/dns-query"), 0).unwrap();
    let query = build_dns_query("passive-retire.doh.test", QueryFamily::Ipv4, 0).unwrap();
    let pool = DohConnectionPool::<u8>::test_roots(fixture.roots.clone(), 44).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let first = runtime
        .block_on(async {
            let (_cancellation_sender, cancellation) = watch::channel(false);
            Box::pin(pool.query(
                1,
                &endpoint,
                routed_endpoint,
                &query.bytes,
                Instant::now() + Duration::from_secs(3),
                cancellation,
            ))
            .await
        })
        .unwrap();
    let generation = first.connection_generation;
    assert_eq!(first.new_connections, 1);
    assert_eq!(
        pool.test_invalidate_ready_sender(&1),
        Some(generation),
        "test precondition did not invalidate the exact ready generation"
    );
    drop(fixture);

    let failure = runtime
        .block_on(async {
            let (_cancellation_sender, cancellation) = watch::channel(false);
            Box::pin(pool.query(
                1,
                &endpoint,
                routed_endpoint,
                &query.bytes,
                Instant::now() + Duration::from_millis(500),
                cancellation,
            ))
            .await
        })
        .unwrap_err();
    runtime.block_on(pool.shutdown());
    assert!(
        matches!(
            failure.failure,
            DohFailure::Tcp | DohFailure::DeadlineExceeded
        ),
        "replacement failure must retain its concrete connect/deadline cause"
    );
    assert_eq!(
        failure.retirements,
        Some(crate::configured_doh::DohRetirementHistory {
            first: generation,
            last: generation,
        })
    );
    assert_eq!(failure.new_connections, 0);
}

#[test]
fn dual_family_doh_rejects_crossed_or_retired_connection_generations() {
    let v4 = "192.0.2.98".parse().unwrap();
    let v6 = "2001:db8::98".parse().unwrap();
    let crossed = combine_family_results(
        FamilyResult::success(vec![v4], None, None, Some(7)),
        FamilyResult::success(vec![v6], None, None, Some(8)),
    );
    assert_eq!(
        crossed.result.unwrap_err(),
        LookupFailure::DohGenerationMismatch
    );
    assert!(crossed.cache_actions.is_empty());

    let retired = combine_family_results(
        FamilyResult::success(vec![v4], None, None, Some(9)),
        FamilyResult {
            requested: true,
            result: Err(LookupFailure::DohRetiredGenerations { first: 9, last: 11 }),
            action: None,
            observed_expiry: None,
            doh_generation: None,
            metadata: FrontendDnsMetadata::default(),
        },
    );
    assert_eq!(
        retired.result.unwrap_err(),
        LookupFailure::DohRetiredGenerations { first: 9, last: 11 }
    );
    assert!(retired.cache_actions.is_empty());

    let displaced = combine_family_results(
        FamilyResult::success(vec![v4], None, None, Some(12)),
        FamilyResult {
            requested: true,
            result: Err(LookupFailure::DohRetiredGenerations { first: 9, last: 11 }),
            action: None,
            observed_expiry: None,
            doh_generation: None,
            metadata: FrontendDnsMetadata::default(),
        },
    );
    assert_eq!(
        displaced.result.unwrap_err(),
        LookupFailure::DohRetiredGenerations { first: 9, last: 11 }
    );
    assert!(displaced.cache_actions.is_empty());

    let coherent = combine_family_results(
        FamilyResult::success(vec![v4], None, None, Some(10)),
        FamilyResult::success(vec![v6], None, None, Some(10)),
    );
    assert_eq!(coherent.result.unwrap(), vec![v4, v6]);
}

#[test]
fn domain_doh_prebody_retirement_preserves_replay_evidence() {
    let v4 = "192.0.2.98".parse().unwrap();
    let v6 = "2001:db8::98".parse().unwrap();
    let crossed_domain = enforce_domain_doh_replay_boundary(
        EndpointFailover::DohPreBodyOnly,
        combine_family_results(
            FamilyResult::success(vec![v4], None, None, Some(7)),
            FamilyResult::success(vec![v6], None, None, Some(8)),
        ),
    );
    assert_eq!(
        crossed_domain.result.unwrap_err(),
        LookupFailure::DohReplayUnsafe
    );
    assert!(crossed_domain.cache_actions.is_empty());

    let domain_retirement = map_domain_doh_failure(
        LookupFailure::Network,
        DohEndpointRetry::AlternateEndpointPreBody,
        Some(DohRetirementHistory {
            first: 13,
            last: 13,
        }),
    );
    assert_eq!(
        domain_retirement,
        LookupFailure::DohDomainPreBodyRetirement {
            first: 13,
            last: 13,
        }
    );
    let domain_retired_sibling = combine_family_results(
        FamilyResult::success(vec![v4], None, None, Some(13)),
        FamilyResult::failure(domain_retirement),
    );
    assert_eq!(
        domain_retired_sibling.result.unwrap_err(),
        LookupFailure::DohReplayUnsafe
    );
    assert!(domain_retired_sibling.cache_actions.is_empty());

    let pre_body_only = combine_family_results(
        FamilyResult::failure(domain_retirement),
        FamilyResult::not_requested(),
    );
    assert_eq!(
        pre_body_only.result.unwrap_err(),
        LookupFailure::DohAlternateEndpoint
    );
    let dual_pre_body = combine_family_results(
        FamilyResult::failure(domain_retirement),
        FamilyResult::failure(LookupFailure::DohAlternateEndpoint),
    );
    assert_eq!(
        dual_pre_body.result.unwrap_err(),
        LookupFailure::DohAlternateEndpoint
    );
    let cached_sibling = combine_family_results(
        FamilyResult::success(vec![v4], None, None, None),
        FamilyResult::failure(domain_retirement),
    );
    assert_eq!(cached_sibling.result.unwrap(), vec![v4]);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "linear pool-key matrix keeps every URL, binding, generation, trust, and policy partition visible"
)]
fn doh_pool_identity_partitions_url_binding_generation_trust_and_policy() {
    let endpoint =
        prepare_doh_endpoint("https://192.0.2.108:8443/dns-query?profile=one", 0).unwrap();
    let alternate_endpoint =
        prepare_doh_endpoint("https://192.0.2.108:8443/dns-query?profile=two", 0).unwrap();
    let binding = RemoteRouteBinding {
        authority: "192.0.2.108".into(),
        port: 8443,
        protocol: RemoteDnsProtocol::Https,
        literal_endpoint: endpoint.literal_socket(),
        routed_endpoint: endpoint.literal_socket(),
        matched_rule: false,
        rule_tag: None,
        outbound_index: 0,
        outbound_tag: "direct".into(),
        strategy: RemoteFreedomStrategy::AsIs,
    };
    let mut alternate_binding = binding.clone();
    alternate_binding.outbound_index = 1;
    alternate_binding.outbound_tag = "alternate".into();
    let identity =
        |endpoint: PreparedDohEndpoint, remote_binding, endpoint_generation, trust| {
            let selected_endpoint = endpoint.literal_socket().unwrap();
            DohExecutionIdentity {
                server_index: 0,
                endpoint,
                selected_endpoint,
                routed_endpoint: selected_endpoint,
                remote_binding,
                endpoint_generation,
                source: DohEndpointSourceIdentity::Literal,
                trust,
            }
        };
    let base = identity(
        endpoint.clone(),
        binding.clone(),
        EndpointGeneration::IMMUTABLE,
        DohTrustIdentity::Test(1),
    );
    let mut keys = HashSet::new();
    keys.insert(DohConnectionKey {
        execution: base.clone(),
        policy_id: 1,
        resolver_scope: None,
    });
    keys.insert(DohConnectionKey {
        execution: identity(
            alternate_endpoint,
            binding.clone(),
            EndpointGeneration::IMMUTABLE,
            DohTrustIdentity::Test(1),
        ),
        policy_id: 1,
        resolver_scope: None,
    });
    keys.insert(DohConnectionKey {
        execution: identity(
            endpoint.clone(),
            alternate_binding,
            EndpointGeneration::IMMUTABLE,
            DohTrustIdentity::Test(1),
        ),
        policy_id: 1,
        resolver_scope: None,
    });
    keys.insert(DohConnectionKey {
        execution: identity(
            endpoint.clone(),
            binding.clone(),
            EndpointGeneration(7),
            DohTrustIdentity::Test(1),
        ),
        policy_id: 1,
        resolver_scope: None,
    });
    keys.insert(DohConnectionKey {
        execution: identity(
            endpoint,
            binding,
            EndpointGeneration::IMMUTABLE,
            DohTrustIdentity::Test(2),
        ),
        policy_id: 1,
        resolver_scope: None,
    });
    keys.insert(DohConnectionKey {
        execution: base.clone(),
        policy_id: 2,
        resolver_scope: None,
    });
    let mut selected = base.clone();
    selected.selected_endpoint = "192.0.2.109:8443".parse().unwrap();
    keys.insert(DohConnectionKey {
        execution: selected,
        policy_id: 1,
        resolver_scope: None,
    });
    let mut routed = base.clone();
    routed.routed_endpoint = "127.0.0.2:8443".parse().unwrap();
    keys.insert(DohConnectionKey {
        execution: routed,
        policy_id: 1,
        resolver_scope: None,
    });
    let mut server = base.clone();
    server.server_index = 1;
    keys.insert(DohConnectionKey {
        execution: server,
        policy_id: 1,
        resolver_scope: None,
    });
    let mut source = base;
    source.source = DohEndpointSourceIdentity::StaticHosts;
    keys.insert(DohConnectionKey {
        execution: source,
        policy_id: 1,
        resolver_scope: None,
    });
    assert_eq!(keys.len(), 10);
}

#[test]
fn peer_reset_fails_only_one_doh_stream_and_preserves_the_generation() {
    let answer = "192.0.2.104".parse().unwrap();
    let fixture = DohFixture::spawn(DohBehavior::ResetFirstStreamThenAnswer {
        address: answer,
        ttl: 60,
    });
    let endpoint = prepare_doh_endpoint(&fixture.endpoint_url("/dns-query"), 0).unwrap();
    let first_query = build_dns_query("peer-reset.doh.test", QueryFamily::Ipv4, 0).unwrap();
    let second_query = build_dns_query("after-reset.doh.test", QueryFamily::Ipv4, 0).unwrap();
    let pool = DohConnectionPool::<u8>::test_roots(fixture.roots.clone(), 46).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let first = runtime
        .block_on(async {
            let (_cancellation_sender, cancellation) = watch::channel(false);
            Box::pin(pool.query(
                1,
                &endpoint,
                fixture.address,
                &first_query.bytes,
                Instant::now() + Duration::from_secs(3),
                cancellation,
            ))
            .await
        })
        .unwrap_err();
    let second = runtime
        .block_on(async {
            let (_cancellation_sender, cancellation) = watch::channel(false);
            Box::pin(pool.query(
                1,
                &endpoint,
                fixture.address,
                &second_query.bytes,
                Instant::now() + Duration::from_secs(3),
                cancellation,
            ))
            .await
        })
        .unwrap();
    runtime.block_on(pool.shutdown());

    assert_eq!(first.failure, DohFailure::H2StreamReset);
    assert_eq!(first.new_connections, 1);
    assert_eq!(first.retirements, None);
    assert_eq!(second.new_connections, 0);
    assert_eq!(
        parse_dns_response_bounded(&second.body, &second_query, MAX_DOH_RESPONSE_BYTES)
            .unwrap()
            .addresses,
        vec![answer]
    );
    wait_for_atomic_value(
        &fixture.active_connections,
        0,
        "peer-reset DoH generation remained active after shutdown",
    );
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 1);
    assert_eq!(fixture.requests.load(Ordering::Acquire), 2);
}

#[test]
fn peer_goaway_and_eof_retire_only_the_exact_doh_generation() {
    let answer = "192.0.2.105".parse().unwrap();
    for (index, behavior, expected_failure) in [
        (
            47_u64,
            DohBehavior::FirstConnectionGoAwayThenAnswer {
                address: answer,
                ttl: 60,
            },
            DohFailure::H2GoAway,
        ),
        (
            48,
            DohBehavior::FirstConnectionEofThenAnswer {
                address: answer,
                ttl: 60,
            },
            DohFailure::H2PeerEof,
        ),
    ] {
        let fixture = DohFixture::spawn(behavior);
        let endpoint = prepare_doh_endpoint(&fixture.endpoint_url("/dns-query"), 0).unwrap();
        let first_query =
            build_dns_query("retired-generation.doh.test", QueryFamily::Ipv4, 0).unwrap();
        let second_query =
            build_dns_query("replacement-generation.doh.test", QueryFamily::Ipv4, 0).unwrap();
        let pool = DohConnectionPool::<u8>::test_roots(fixture.roots.clone(), index).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let first = runtime
            .block_on(async {
                let (_cancellation_sender, cancellation) = watch::channel(false);
                Box::pin(pool.query(
                    1,
                    &endpoint,
                    fixture.address,
                    &first_query.bytes,
                    Instant::now() + Duration::from_secs(3),
                    cancellation,
                ))
                .await
            })
            .unwrap_err();
        let second = runtime
            .block_on(async {
                let (_cancellation_sender, cancellation) = watch::channel(false);
                Box::pin(pool.query(
                    1,
                    &endpoint,
                    fixture.address,
                    &second_query.bytes,
                    Instant::now() + Duration::from_secs(3),
                    cancellation,
                ))
                .await
            })
            .unwrap();
        runtime.block_on(pool.shutdown());

        assert_eq!(first.failure, expected_failure);
        assert_eq!(first.new_connections, 1);
        let retirements = first
            .retirements
            .expect("connection-fatal peer event must retain generation evidence");
        assert_eq!(retirements.first, retirements.last);
        assert_eq!(second.new_connections, 1);
        assert_eq!(
            parse_dns_response_bounded(&second.body, &second_query, MAX_DOH_RESPONSE_BYTES)
                .unwrap()
                .addresses,
            vec![answer]
        );
        wait_for_atomic_value(
            &fixture.active_connections,
            0,
            "retired DoH generation remained active after replacement shutdown",
        );
        assert_eq!(fixture.accepts.load(Ordering::Acquire), 2);
        assert_eq!(
            fixture.requests.load(Ordering::Acquire),
            usize::from(expected_failure == DohFailure::H2GoAway) + 1
        );
    }
}

#[test]
fn cancelling_one_doh_stream_preserves_its_sibling_and_shared_connection() {
    let ipv4 = Ipv4Addr::new(192, 0, 2, 101);
    let ipv6 = "2001:db8::101".parse().unwrap();
    let fixture = DohFixture::spawn(DohBehavior::HoldIpv4AnswerIpv6 {
        ipv4,
        ipv6,
        ttl: 60,
    });
    let endpoint = prepare_doh_endpoint(&fixture.endpoint_url("/dns-query"), 0).unwrap();
    let pool = DohConnectionPool::<u8>::test_roots(fixture.roots.clone(), 43_u64).unwrap();
    let ipv4_query = build_dns_query("cancel-one.doh.test", QueryFamily::Ipv4, 0).unwrap();
    let ipv6_query = build_dns_query("sibling.doh.test", QueryFamily::Ipv6, 0).unwrap();
    let follow_up_query =
        build_dns_query("after-cancel.doh.test", QueryFamily::Ipv6, 0).unwrap();

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (cancelled, sibling, follow_up) = runtime.block_on(async {
        let (cancel_sender, cancellation) = watch::channel(false);
        let first_pool = pool.clone();
        let first_endpoint = endpoint.clone();
        let first_query = ipv4_query.clone();
        let routed_endpoint = fixture.address;
        let pending = tokio::spawn(async move {
            Box::pin(first_pool.query(
                1,
                &first_endpoint,
                routed_endpoint,
                &first_query.bytes,
                Instant::now() + Duration::from_secs(3),
                cancellation,
            ))
            .await
        });
        let request_deadline = Instant::now() + Duration::from_secs(2);
        while fixture.requests.load(Ordering::Acquire) < 1 && Instant::now() < request_deadline
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            fixture.requests.load(Ordering::Acquire),
            1,
            "pending IPv4 stream did not reach the DoH fixture"
        );

        let (_sibling_sender, sibling_cancellation) = watch::channel(false);
        let sibling = Box::pin(pool.query(
            1,
            &endpoint,
            fixture.address,
            &ipv6_query.bytes,
            Instant::now() + Duration::from_secs(3),
            sibling_cancellation,
        ))
        .await
        .unwrap();
        cancel_sender.send_replace(true);
        let cancelled = pending.await.unwrap().unwrap_err();

        let (_follow_up_sender, follow_up_cancellation) = watch::channel(false);
        let follow_up = Box::pin(pool.query(
            1,
            &endpoint,
            fixture.address,
            &follow_up_query.bytes,
            Instant::now() + Duration::from_secs(3),
            follow_up_cancellation,
        ))
        .await
        .unwrap();
        pool.shutdown().await;
        (cancelled, sibling, follow_up)
    });

    assert_eq!(cancelled.failure, DohFailure::Cancelled);
    assert_eq!(cancelled.new_connections, 1);
    assert_eq!(cancelled.retirements, None);
    assert_doh_answer(&sibling.body, &ipv6_query, IpAddr::V6(ipv6));
    assert_doh_answer(&follow_up.body, &follow_up_query, IpAddr::V6(ipv6));
    assert_eq!(
        sibling.connection_generation,
        follow_up.connection_generation
    );
    assert_eq!(sibling.new_connections, 0);
    assert_eq!(follow_up.new_connections, 0);
    wait_for_atomic(
        &fixture.stream_resets,
        1,
        "cancelled DoH stream did not reach the peer as an exact reset",
    );
    wait_for_atomic_value(
        &fixture.active_connections,
        0,
        "single-stream cancellation left the shared DoH connection active after shutdown",
    );
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 1);
    assert_eq!(fixture.requests.load(Ordering::Acquire), 3);
    fixture.assert_healthy();
}

#[test]
fn remote_doh_dns_parse_obeys_the_existing_absolute_deadline() {
    let query = build_dns_query("doh-parse-deadline.test", QueryFamily::Ipv4, 0).unwrap();
    let answer = "192.0.2.225".parse().unwrap();
    let body = answer_response(&query.bytes, answer, 60);
    let started = Instant::now();
    let deadline = started + Duration::from_secs(1);

    let mut before_deadline = [started, started].into_iter();
    let parsed = parse_doh_response_with_deadline(&body, &query, deadline, || {
        before_deadline.next().unwrap()
    })
    .unwrap();
    assert_eq!(parsed.addresses, vec![answer]);

    let mut crosses_deadline = [started, deadline].into_iter();
    let error = parse_doh_response_with_deadline(&body, &query, deadline, || {
        crosses_deadline.next().unwrap()
    })
    .unwrap_err();
    assert_eq!(error, LookupFailure::DeadlineExceeded);
    assert_eq!(
        map_domain_doh_failure(error, DohEndpointRetry::Never, None),
        LookupFailure::DohReplayUnsafe
    );
    assert_eq!(
        map_domain_doh_failure(
            LookupFailure::DeadlineExceeded,
            DohEndpointRetry::AlternateEndpointPreBody,
            None,
        ),
        LookupFailure::DohAlternateEndpoint
    );
}

#[test]
fn remote_domain_authority_strategy_filters_and_orders_explicit_ips() {
    let v4a = "192.0.2.1:5353".parse().unwrap();
    let v4b = "192.0.2.2:5353".parse().unwrap();
    let v6a = "[2001:db8::1]:5353".parse().unwrap();
    let v6b = "[2001:db8::2]:5353".parse().unwrap();
    let mixed = [v6a, v4a, v6b, v4b];
    let ordered = |strategy| {
        remote_binding_for_test(strategy, 0, "direct")
            .order_endpoints(&mixed)
            .unwrap()
    };

    assert_eq!(ordered(RemoteFreedomStrategy::AsIs).as_ref(), mixed);
    assert_eq!(ordered(RemoteFreedomStrategy::UseIp).as_ref(), mixed);
    assert_eq!(ordered(RemoteFreedomStrategy::ForceIp).as_ref(), mixed);
    assert_eq!(ordered(RemoteFreedomStrategy::UseIpv4).as_ref(), [v4a, v4b]);
    assert_eq!(
        ordered(RemoteFreedomStrategy::ForceIpv6).as_ref(),
        [v6a, v6b]
    );
    assert_eq!(
        ordered(RemoteFreedomStrategy::UseIpv4ThenIpv6).as_ref(),
        [v4a, v4b, v6a, v6b]
    );
    assert_eq!(
        ordered(RemoteFreedomStrategy::ForceIpv6ThenIpv4).as_ref(),
        [v6a, v6b, v4a, v4b]
    );
    assert_eq!(
        remote_binding_for_test(RemoteFreedomStrategy::UseIpv6, 0, "direct")
            .order_endpoints(&[v4a])
            .unwrap_err(),
        LookupFailure::RemoteAuthorityNoAddress
    );

    let https_ordered = |strategy| {
        let mut binding = remote_binding_for_test(strategy, 0, "direct");
        binding.protocol = RemoteDnsProtocol::Https;
        binding.order_endpoints(&mixed).unwrap()
    };
    assert_eq!(
        https_ordered(RemoteFreedomStrategy::UseIpv6ThenIpv4).as_ref(),
        [v6a, v6b, v4a, v4b]
    );
    let mut https_v6 = remote_binding_for_test(RemoteFreedomStrategy::UseIpv6, 0, "direct");
    https_v6.protocol = RemoteDnsProtocol::Https;
    assert_eq!(
        https_v6.order_endpoints(&[v4a]).unwrap_err(),
        LookupFailure::RemoteAuthorityNoAddress
    );
}

#[test]
fn remote_domain_binding_partitions_answer_and_bootstrap_caches() {
    let direct = remote_binding_for_test(RemoteFreedomStrategy::AsIs, 0, "direct");
    let alternate = remote_binding_for_test(RemoteFreedomStrategy::ForceIpv4, 1, "alt");
    let endpoint = "127.0.0.1:5353".parse().unwrap();
    let key = |binding| CacheKey {
        domain: "cache-partition.test".into(),
        question: CacheQuestion::Address(QueryFamily::Ipv4),
        server: CacheServerIdentity::Domain {
            transport: PreparedDnsTransport::TcpRemote,
            server_index: 0,
            endpoint,
            generation: EndpointGeneration(7),
            remote_binding: Some(binding),
        },
        policy_id: 9,
        resolver_scope: None,
    };
    assert!(key(direct.clone()) != key(alternate.clone()));

    let now = Instant::now();
    let expires = now + Duration::from_mins(1);
    let mut cache = BootstrapCache::new(1);
    let (inserted, rebound, previous) = cache.commit(
        BootstrapCacheCommit {
            server_index: 0,
            endpoints: Arc::from([endpoint]),
            expires: Some(expires),
            generation: EndpointGeneration(7),
            source: BootstrapSourceIdentity {
                index: 0,
                policy_id: 9,
                transport: PreparedDnsTransport::Classic,
                endpoint: "127.0.0.1:53".parse().unwrap(),
                doh: None,
            },
            remote_binding: Some(direct.clone()),
            resolver_scope: None,
        },
        now,
    );
    assert!(inserted);
    assert!(!rebound);
    assert_eq!(previous, None);
    assert!(cache.peek(0, Some(&direct), None, now).is_some());
    assert!(cache.peek(0, Some(&alternate), None, now).is_none());
    assert!(cache.peek(0, None, None, now).is_none());
}

#[test]
fn cache_identity_partitions_all_three_dns_transports() {
    let endpoint = "127.0.0.1:53".parse().unwrap();
    let key = |transport| CacheKey {
        domain: "transport-cache.test".into(),
        question: CacheQuestion::Address(QueryFamily::Ipv4),
        server: CacheServerIdentity::Literal {
            transport,
            endpoint,
        },
        policy_id: 7,
        resolver_scope: None,
    };
    let now = Instant::now();
    let expires = now + Duration::from_mins(1);
    let transports = [
        PreparedDnsTransport::Classic,
        PreparedDnsTransport::TcpLocal,
        PreparedDnsTransport::TcpRemote,
    ];
    for source in transports {
        let mut cache = AnswerCache::default();
        assert!(cache.insert(
            key(source),
            vec!["192.0.2.120".parse().unwrap()],
            expires,
            now
        ));
        for candidate in transports {
            assert_eq!(
                cache.peek(&key(candidate), now).is_some(),
                candidate == source,
                "source={source:?} candidate={candidate:?}"
            );
        }
    }
}

#[test]
fn application_cache_touch_never_extends_the_wire_ttl() {
    let key = CacheKey {
        domain: "answer-no-touch.test".into(),
        question: CacheQuestion::Address(QueryFamily::Ipv4),
        server: CacheServerIdentity::Literal {
            transport: PreparedDnsTransport::TcpLocal,
            endpoint: "127.0.0.1:53".parse().unwrap(),
        },
        policy_id: 9,
        resolver_scope: None,
    };
    let now = Instant::now();
    let expires = now + Duration::from_secs(1);
    let mut cache = AnswerCache::default();
    assert!(cache.insert(
        key.clone(),
        vec!["192.0.2.121".parse().unwrap()],
        expires,
        now
    ));
    cache.touch(&key, now + Duration::from_millis(400));
    assert!(
        cache
            .peek(&key, now + Duration::from_millis(1_100))
            .is_none()
    );
}

#[test]
fn inactive_factory_rejects_before_starting_an_owner() {
    assert!(matches!(
        spawn_configured_network(&PreparedDnsPlan::inactive()),
        Err(ConfiguredNetworkSpawnError::InactivePlan)
    ));
}

#[test]
fn configured_network_observer_tracks_join_without_retaining_the_owner() {
    let plan = classic_plan("127.0.0.1:53".parse().unwrap(), 500, false);
    let parts = spawn_configured_network(&plan).unwrap();
    let observer = parts.owner.observer();
    let retained = observer.clone();
    assert_eq!(Arc::strong_count(&parts.owner.control), 1);
    let live = observer.snapshot().unwrap();
    assert_eq!(live.worker_running, Some(true));
    assert_eq!(live.worker_finished, Some(false));
    assert!(!live.worker_joined);
    assert!(!live.cancelled);
    assert_eq!(live.queued_commands, 0);
    assert_eq!(live.queue_capacity, COMMAND_QUEUE_CAPACITY);
    let report = parts.owner.finish().unwrap();
    let terminal = retained.snapshot().unwrap();
    assert!(terminal.cancelled && terminal.worker_joined && !terminal.worker_panicked);
    assert_eq!(terminal.worker_running, Some(false));
    assert_eq!(terminal.worker_finished, Some(true));
    assert_eq!(terminal.queued_commands, 0);
    assert_eq!(terminal.report, report);
    drop(parts.owner);
    assert!(observer.snapshot().is_none());
    assert!(retained.snapshot().is_none());
}

#[test]
fn retained_configured_observer_does_not_prevent_drop_join_or_accept_new_work() {
    let plan = classic_plan("127.0.0.1:53".parse().unwrap(), 500, false);
    let parts = spawn_configured_network(&plan).unwrap();
    let observer = parts.owner.observer();
    let resolver = parts.resolver.clone();
    drop(parts);
    assert!(observer.snapshot().is_none());
    assert!(
        resolver
            .lookup(
                &DomainName::new("observer-after-drop.test").unwrap(),
                ResolveQuery::IPV4
            )
            .is_err()
    );
}

#[test]
fn cache_retention_gauges_count_storage_separately_from_hits_and_expiry() {
    let endpoint = "127.0.0.1:53".parse().unwrap();
    let plan = classic_plan(endpoint, 500, false);
    let counters = Arc::new(SharedCounters::default());
    let mut owner = OwnerState::new(plan.clone(), Arc::clone(&counters));
    let key = CacheKey {
        domain: "retention.test".into(),
        question: CacheQuestion::Address(QueryFamily::Ipv4),
        server: CacheServerIdentity::Literal {
            transport: PreparedDnsTransport::Classic,
            endpoint,
        },
        policy_id: 9,
        resolver_scope: None,
    };
    let expires = Instant::now() + Duration::from_secs(1);
    owner.apply_cache_actions(
        vec![CacheAction::Insert {
            key: key.clone(),
            addresses: vec!["192.0.2.121".parse().unwrap()],
            expires,
            metadata: FrontendDnsMetadata::default(),
        }],
        &counters,
    );
    assert_eq!(
        counters
            .answer_cache_retained_entries
            .load(Ordering::Acquire),
        1
    );
    assert_eq!(counters.snapshot().cache_hits(), 0);
    assert_eq!(counters.snapshot().cache_inserts(), 1);
    // Expiry changes validity without a cache mutation or eviction.
    assert!(
        owner
            .cache
            .frontend_entry(&key, expires + Duration::from_secs(1))
            .is_none()
    );
    owner.observe_cache_retention();
    assert_eq!(
        counters
            .answer_cache_retained_entries
            .load(Ordering::Acquire),
        1
    );
    owner.apply_bootstrap_actions(
        vec![BootstrapCacheAction::Commit(BootstrapCacheCommit {
            server_index: 0,
            endpoints: Arc::from([endpoint]),
            expires: Some(expires),
            generation: EndpointGeneration(1),
            source: BootstrapSourceIdentity {
                index: 0,
                policy_id: plan.servers[0].policy_id,
                transport: plan.servers[0].transport,
                endpoint,
                doh: None,
            },
            remote_binding: None,
            resolver_scope: None,
        })],
        &counters,
    );
    assert_eq!(
        counters
            .bootstrap_cache_retained_entries
            .load(Ordering::Acquire),
        1
    );
    assert_eq!(
        counters
            .bootstrap_last_endpoint_sets
            .load(Ordering::Acquire),
        1
    );
    Arc::make_mut(&mut owner.bootstrap_cache).remove_generation(0, EndpointGeneration(1));
    owner.observe_cache_retention();
    assert_eq!(
        counters
            .bootstrap_cache_retained_entries
            .load(Ordering::Acquire),
        0
    );
    assert_eq!(
        counters
            .bootstrap_last_endpoint_sets
            .load(Ordering::Acquire),
        1
    );
}

#[test]
fn configured_network_rejects_missing_platform_coverage_before_owner_start() {
    let plan = classic_plan("127.0.0.1:53".parse().unwrap(), 500, false);
    let platform = crate::PlatformNetwork::new(
        Arc::new(crate::AllowAllSocketPolicy),
        crate::PlatformNetworkCoverage::none(),
    );
    assert!(matches!(
        spawn_configured_network_with_platform(&plan, platform.clone()),
        Err(ConfiguredNetworkSpawnError::PlatformCoverage(
            crate::PlatformNetworkError::UnsupportedPurpose {
                purpose: crate::PlatformNetworkPurpose::DnsClassicUdp,
            }
        ))
    ));
    assert_eq!(platform.report(), crate::PlatformNetworkReport::default());
}

#[test]
fn classic_udp_and_tc_fallback_share_the_instance_platform_boundary() {
    let answer = "192.0.2.241".parse().unwrap();
    let (server, fixture) = spawn_udp_tc_tcp_fixture(Some((answer, 60)));
    let plan = classic_plan(server, 500, false);
    let (policy, platform) = recording_platform(&[
        crate::PlatformNetworkPurpose::DnsClassicUdp,
        crate::PlatformNetworkPurpose::DnsTcp,
    ]);
    let parts = spawn_configured_network_with_platform(&plan, platform.clone()).unwrap();

    assert_eq!(lookup_v4(&parts, "platform-tc.test").unwrap(), vec![answer]);
    let report = parts.owner.finish().unwrap();
    fixture.join().unwrap();

    assert_eq!(
        recorded_socket_events(&policy),
        vec![
            (
                1,
                crate::PlatformNetworkPurpose::DnsClassicUdp,
                crate::PlatformSocketKind::Udp,
                crate::PlatformAddressFamily::Ipv4,
            ),
            (
                2,
                crate::PlatformNetworkPurpose::DnsTcp,
                crate::PlatformSocketKind::Tcp,
                crate::PlatformAddressFamily::Ipv4,
            ),
        ]
    );
    let platform_report = platform.report();
    assert_eq!(platform_report.sockets_created(), 2);
    assert_eq!(platform_report.policy_calls(), 2);
    assert_eq!(platform_report.sockets_protected(), 2);
    assert_eq!(platform_report.sockets_bound(), 2);
    assert_eq!(platform_report.connects_started(), 1);
    assert_eq!(platform_report.connects_completed(), 1);
    assert_eq!(platform_report.failures(), 0);
    assert_eq!(report.udp_queries(), 1);
    assert_eq!(report.tcp_fallbacks(), 1);
    assert_eq!(report.configured_tcp_connects(), 0);
}

#[test]
fn hosts_alias_drives_domain_server_selection_before_default_fallback() {
    let default = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.10".parse().unwrap(),
        ttl: 60,
    });
    let matched = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.20".parse().unwrap(),
        ttl: 60,
    });
    let plan = prepare_native_dns(&format!(
        r#"{{
            "ipStrategy": "ipv4Only",
            "resolvers": [
                {{
                    "tag": "local-hosts",
                    "type": "hosts",
                    "settings": {{"entries": {{"original.test": "alias.test"}}}}
                }},
                {{
                    "tag": "default",
                    "type": "udp",
                    "server": {{"address": "{}", "port": {}}},
                    "timeoutSecs": 1
                }},
                {{
                    "tag": "matched",
                    "type": "udp",
                    "server": {{"address": "{}", "port": {}}},
                    "timeoutSecs": 1
                }}
            ],
            "rules": [
                {{"when": {{"domain": ["original.test"]}}, "action": {{"type": "route", "resolver": "local-hosts"}}}},
                {{"when": {{"domain": ["alias.test"]}}, "action": {{"type": "route", "resolver": "matched"}}}}
            ],
            "final": "default"
        }}"#,
        default.address.ip(),
        default.address.port(),
        matched.address.ip(),
        matched.address.port(),
    ))
    .unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    assert_eq!(
        lookup_v4(&parts, "original.test").unwrap(),
        vec!["192.0.2.20".parse::<IpAddr>().unwrap()]
    );
    let report = parts.owner.finish().unwrap();
    assert_eq!(default.requests.load(Ordering::Acquire), 0);
    assert_eq!(matched.requests.load(Ordering::Acquire), 1);
    assert_eq!(report.server_attempts(), 1);
}

#[test]
fn sequential_server_timeout_falls_back_within_one_absolute_deadline() {
    let silent = UdpFixture::spawn(UdpBehavior::Silent);
    let accepted = UdpFixture::spawn(UdpBehavior::Answer {
        address: "198.51.100.25".parse().unwrap(),
        ttl: 60,
    });
    let plan = prepare_native_dns(&format!(
        r#"{{
            "ipStrategy": "ipv4Only",
            "timeoutSecs": 2,
            "resolvers": [
                {{
                    "tag": "first",
                    "type": "udp",
                    "server": {{"address": "{}", "port": {}}},
                    "retries": 0,
                    "timeoutSecs": 1
                }},
                {{
                    "tag": "second",
                    "type": "udp",
                    "server": {{"address": "{}", "port": {}}},
                    "retries": 0,
                    "timeoutSecs": 1
                }},
                {{
                    "tag": "fallback-group",
                    "type": "group",
                    "settings": {{"strategy": "fallback", "members": ["first", "second"]}}
                }}
            ],
            "final": "fallback-group"
        }}"#,
        silent.address.ip(),
        silent.address.port(),
        accepted.address.ip(),
        accepted.address.port(),
    ))
    .unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    let started = Instant::now();
    assert_eq!(
        lookup_v4(&parts, "timeout-fallback.test").unwrap(),
        vec!["198.51.100.25".parse::<IpAddr>().unwrap()]
    );
    assert!(started.elapsed() < Duration::from_secs(2));
    let report = parts.owner.finish().unwrap();
    assert_eq!(silent.requests.load(Ordering::Acquire), 1);
    assert_eq!(accepted.requests.load(Ordering::Acquire), 1);
    assert_eq!(report.server_attempts(), 2);
    assert_eq!(report.policy_fallbacks(), 1);
    assert_eq!(report.cache_inserts(), 1);
}

#[test]
fn dual_family_deadline_returns_partial_success_and_reuses_its_cache() {
    for (family, address) in [
        (QueryFamily::Ipv4, "192.0.2.40".parse::<IpAddr>().unwrap()),
        (QueryFamily::Ipv6, "2001:db8::40".parse::<IpAddr>().unwrap()),
    ] {
        let fixture = UdpFixture::spawn(UdpBehavior::AnswerFamily {
            family,
            address,
            ttl: 60,
        });
        let parts = spawn_configured_network(&dual_plan(fixture.address, 1_000)).unwrap();
        let started = Instant::now();
        for _ in 0..2 {
            assert_eq!(
                parts
                    .resolver
                    .lookup(
                        &DomainName::new("partial.test").unwrap(),
                        ResolveQuery::BOTH,
                    )
                    .unwrap(),
                vec![address]
            );
        }
        assert!(started.elapsed() < Duration::from_secs(3));
        let report = parts.owner.finish().unwrap();
        assert_eq!(fixture.requests.load(Ordering::Acquire), 3);
        assert_eq!(report.udp_queries(), 3);
        assert_eq!(report.lookups_succeeded(), 2);
        assert_eq!(report.cache_inserts(), 1);
        assert_eq!(report.cache_hits(), 1);
    }
}

#[test]
fn cancelling_after_one_family_answer_drops_unpublished_cache_action() {
    let fixture = UdpFixture::spawn(UdpBehavior::AnswerFamily {
        family: QueryFamily::Ipv4,
        address: "192.0.2.41".parse().unwrap(),
        ttl: 60,
    });
    let parts = spawn_configured_network(&dual_plan(fixture.address, 2_000)).unwrap();
    let resolver = parts.resolver.clone();
    let lookup = thread::spawn(move || {
        resolver.lookup(
            &DomainName::new("cancel-partial.test").unwrap(),
            ResolveQuery::BOTH,
        )
    });
    let started = Instant::now();
    while fixture.requests.load(Ordering::Acquire) < 2
        && started.elapsed() < Duration::from_secs(1)
    {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(fixture.requests.load(Ordering::Acquire), 2);
    thread::sleep(Duration::from_millis(25));
    parts.owner.cancel();
    assert!(lookup.join().unwrap().is_err());
    let report = parts.owner.finish().unwrap();
    assert_eq!(report.cache_inserts(), 0);
    assert!(report.cancelled() >= 1);
}

#[test]
fn cancel_linearizes_before_paused_dns_publication_and_cache_commit() {
    let fixture = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.42".parse().unwrap(),
        ttl: 60,
    });
    let parts = spawn_configured_network(&classic_plan(fixture.address, 1_000, false)).unwrap();
    let (publication_reached, publication_release) = pause_next_publication(&parts);
    let resolver = parts.resolver.clone();
    let lookup = thread::spawn(move || {
        resolver.lookup(
            &DomainName::new("publication-race.test").unwrap(),
            ResolveQuery::IPV4,
        )
    });
    publication_reached
        .recv_timeout(Duration::from_secs(1))
        .unwrap();

    parts.owner.cancel();
    publication_release.send(()).unwrap();
    assert!(lookup.join().unwrap().is_err());
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.requests.load(Ordering::Acquire), 1);
    assert_eq!(report.cache_inserts(), 0);
    assert_eq!(report.lookups_succeeded(), 0);
    assert!(report.cancelled() >= 1);
}

#[test]
fn owner_udp_cache_disable_ttl_zero_and_source_validation() {
    let fixture = UdpFixture::spawn(UdpBehavior::WrongSourceThenAnswer {
        address: "192.0.2.10".parse().unwrap(),
        ttl: 60,
    });
    let parts = spawn_configured_network(&classic_plan(fixture.address, 500, false)).unwrap();
    assert_eq!(
        lookup_v4(&parts, "cache.test").unwrap(),
        vec!["192.0.2.10".parse::<IpAddr>().unwrap()]
    );
    assert!(lookup_v4(&parts, "cache.test").is_ok());
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.requests.load(Ordering::Acquire), 1);
    assert_eq!(report.udp_queries(), 1);
    assert_eq!(report.cache_hits(), 1);
    assert_eq!(report.bootstrap_lookups(), 0);
    assert_eq!(report.bootstrap_root_attempts(), 0);
    assert_eq!(report.bootstrap_cache_hits(), 0);
    assert_eq!(report.bootstrap_cache_inserts(), 0);
    assert_eq!(report.endpoint_failovers(), 0);
    assert_eq!(report.endpoint_rebinds(), 0);

    let fixture = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.11".parse().unwrap(),
        ttl: 60,
    });
    let parts = spawn_configured_network(&classic_plan(fixture.address, 500, true)).unwrap();
    assert!(lookup_v4(&parts, "disabled.test").is_ok());
    assert!(lookup_v4(&parts, "disabled.test").is_ok());
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.requests.load(Ordering::Acquire), 2);
    assert_eq!(report.cache_inserts(), 0);

    let fixture = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.12".parse().unwrap(),
        ttl: 0,
    });
    let parts = spawn_configured_network(&classic_plan(fixture.address, 500, false)).unwrap();
    assert!(lookup_v4(&parts, "ttl-zero.test").is_ok());
    assert!(lookup_v4(&parts, "ttl-zero.test").is_ok());
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.requests.load(Ordering::Acquire), 2);
    assert_eq!(report.cache_inserts(), 0);
}

#[test]
fn nonzero_ttl_expiry_forces_a_new_wire_query() {
    let fixture = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.14".parse().unwrap(),
        ttl: 1,
    });
    let parts = spawn_configured_network(&classic_plan(fixture.address, 500, false)).unwrap();
    assert!(lookup_v4(&parts, "ttl-expiry.test").is_ok());
    assert!(lookup_v4(&parts, "ttl-expiry.test").is_ok());
    assert_eq!(fixture.requests.load(Ordering::Acquire), 1);
    thread::sleep(Duration::from_millis(1_100));
    assert!(lookup_v4(&parts, "ttl-expiry.test").is_ok());
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.requests.load(Ordering::Acquire), 2);
    assert_eq!(report.udp_queries(), 2);
    assert_eq!(report.cache_hits(), 1);
    assert_eq!(report.cache_inserts(), 2);
}

#[test]
fn timeout_and_late_response_do_not_populate_cache() {
    let fixture = UdpFixture::spawn(UdpBehavior::DelayFirst {
        address: "192.0.2.13".parse().unwrap(),
        ttl: 60,
        // Deliberately arrives after the 200 ms network deadline but
        // inside the caller's fixed publication grace.
        delay: Duration::from_millis(250),
    });
    let parts = spawn_configured_network(&classic_plan(fixture.address, 1_000, false)).unwrap();
    assert!(
        parts
            .resolver
            .lookup_with_context(
                &DomainName::new("late.test").unwrap(),
                ResolveQuery::IPV4,
                Instant::now() + Duration::from_millis(200),
                &CancellationToken::new(),
            )
            .is_err()
    );
    let (drained, drained_receiver) = std_mpsc::sync_channel(1);
    parts
        .resolver
        .shared
        .commands
        .try_send(OwnerCommand::Drain { drained })
        .unwrap();
    drained_receiver
        .recv_timeout(Duration::from_secs(2))
        .unwrap();
    wait_for_atomic(&fixture.responses, 1, "delayed first UDP response was not sent");
    assert_eq!(
        lookup_v4(&parts, "late.test").unwrap(),
        vec!["192.0.2.13".parse::<IpAddr>().unwrap()]
    );
    assert!(lookup_v4(&parts, "late.test").is_ok());
    let report = parts.owner.finish().unwrap();
    assert_eq!(fixture.requests.load(Ordering::Acquire), 2);
    assert_eq!(report.udp_queries(), 2);
    assert_eq!(report.cache_hits(), 1);
    assert!(report.timeouts() >= 1);
}

#[test]
fn ignored_id_responses_have_fixed_saturation_bound() {
    let fixture = UdpFixture::spawn(UdpBehavior::WrongIds {
        count: MAX_IGNORED_RESPONSES + 1,
    });
    let parts = spawn_configured_network(&classic_plan(fixture.address, 500, false)).unwrap();
    let error = lookup_v4(&parts, "wrong-id.test").unwrap_err();
    assert!(error.to_string().contains("malformed"));
    parts.owner.finish().unwrap();
}

#[test]
fn cancel_wakes_active_lookup_rejects_later_work_and_joins() {
    let fixture = UdpFixture::spawn(UdpBehavior::Silent);
    let parts = spawn_configured_network(&classic_plan(fixture.address, 2_000, false)).unwrap();
    let resolver = parts.resolver.clone();
    let started = Instant::now();
    let lookup = thread::spawn(move || {
        resolver.lookup(&DomainName::new("cancel.test").unwrap(), ResolveQuery::IPV4)
    });
    while fixture.requests.load(Ordering::Acquire) == 0
        && started.elapsed() < Duration::from_secs(1)
    {
        thread::sleep(Duration::from_millis(5));
    }
    let cancel_started = Instant::now();
    parts.owner.cancel();
    assert!(lookup.join().unwrap().is_err());
    assert!(
        cancel_started.elapsed() < CANCELLATION_BOUND + Duration::from_millis(250),
        "active UDP lookup exceeded the cancellation publication bound"
    );
    assert!(lookup_v4(&parts, "after-cancel.test").is_err());
    let report = parts.owner.finish().unwrap();
    assert!(report.cancelled() >= 1);
}

#[test]
fn concurrent_cancel_callers_publish_one_sticky_wake() {
    let fixture = UdpFixture::spawn(UdpBehavior::Silent);
    let parts = spawn_configured_network(&classic_plan(fixture.address, 2_000, false)).unwrap();
    let resolver = parts.resolver.clone();
    let lookup = thread::spawn(move || {
        resolver.lookup(
            &DomainName::new("concurrent-cancel.test").unwrap(),
            ResolveQuery::IPV4,
        )
    });
    let wait_deadline = Instant::now() + Duration::from_secs(1);
    while fixture.requests.load(Ordering::Acquire) == 0 && Instant::now() < wait_deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(fixture.requests.load(Ordering::Acquire), 1);

    let participants = 8;
    let barrier = Arc::new(Barrier::new(participants + 1));
    let mut joins = Vec::new();
    for _ in 0..participants {
        let owner = parts.owner.clone();
        let barrier = Arc::clone(&barrier);
        joins.push(thread::spawn(move || {
            barrier.wait();
            owner.cancel();
        }));
    }
    barrier.wait();
    for join in joins {
        join.join().unwrap();
    }
    assert!(lookup.join().unwrap().is_err());
    let report = parts.owner.finish().unwrap();
    assert!(report.cancelled() >= 1);
}

#[test]
fn bounded_queue_saturates_without_detached_work() {
    let fixture = UdpFixture::spawn(UdpBehavior::Silent);
    let parts = spawn_configured_network(&classic_plan(fixture.address, 300, false)).unwrap();
    let resolver = parts.resolver.clone();
    let participants = COMMAND_QUEUE_CAPACITY * 2 + 10;
    let barrier = Arc::new(Barrier::new(participants + 1));
    let mut joins = Vec::new();
    for index in 0..participants {
        let resolver = resolver.clone();
        let barrier = Arc::clone(&barrier);
        joins.push(thread::spawn(move || {
            barrier.wait();
            resolver.lookup(
                &DomainName::new(format!("queue-{index}.test")).unwrap(),
                ResolveQuery::IPV4,
            )
        }));
    }
    barrier.wait();
    for join in joins {
        let _ = join.join().unwrap();
    }
    let report = parts.owner.finish().unwrap();
    assert!(report.queue_saturation() > 0);
}

#[test]
fn abandoned_queued_command_is_skipped_without_a_second_packet() {
    let fixture = UdpFixture::spawn(UdpBehavior::Answer {
        address: "192.0.2.15".parse().unwrap(),
        ttl: 60,
    });
    let parts = spawn_configured_network(&classic_plan(fixture.address, 1_000, false)).unwrap();
    let (publication_reached, publication_release) = pause_next_publication(&parts);
    let first_resolver = parts.resolver.clone();
    let first = thread::spawn(move || {
        first_resolver.lookup(
            &DomainName::new("queue-first.test").unwrap(),
            ResolveQuery::IPV4,
        )
    });
    publication_reached
        .recv_timeout(Duration::from_secs(2))
        .unwrap();
    let request_deadline = Instant::now() + Duration::from_secs(2);
    while fixture.requests.load(Ordering::Acquire) < 1 && Instant::now() < request_deadline {
        thread::sleep(Duration::from_millis(5));
    }
    let first_request_count = fixture.requests.load(Ordering::Acquire);
    if first_request_count != 1 {
        publication_release.send(()).unwrap();
        let _ = first.join();
        let _ = parts.owner.finish();
        panic!("first DNS request did not reach the fixture: got {first_request_count}");
    }
    let second_resolver = parts.resolver.clone();
    let second = thread::spawn(move || {
        second_resolver.lookup(
            &DomainName::new("queue-abandoned.test").unwrap(),
            ResolveQuery::IPV4,
        )
    });

    let first_result = first.join().unwrap();
    let second_result = second.join().unwrap();
    let requests_before_release = fixture.requests.load(Ordering::Acquire);
    publication_release.send(()).unwrap();
    let report = parts.owner.finish().unwrap();
    assert!(first_result.is_err());
    assert!(second_result.is_err());
    assert_eq!(requests_before_release, 1);
    assert_eq!(fixture.requests.load(Ordering::Acquire), 1);
    assert_eq!(report.commands_admitted(), 2);
    assert_eq!(report.udp_queries(), 1);
    assert_eq!(report.cache_inserts(), 0);
    assert!(report.timeouts() >= 2);
}

#[test]
fn tc_response_uses_bounded_tcp_fallback() {
    let (tcp, udp, address) = bind_udp_tcp_fixture().unwrap();
    tcp.set_nonblocking(true).unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let fixture = thread::spawn(move || {
        let mut udp_query = [0_u8; 512];
        let (length, peer) = udp.recv_from(&mut udp_query).unwrap();
        udp.send_to(&truncated_response(&udp_query[..length]), peer)
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let (mut stream, _) = loop {
            match tcp.accept() {
                Ok(connection) => break connection,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline);
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("TCP fixture accept failed: {error}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut framed_length = [0_u8; 2];
        stream.read_exact(&mut framed_length).unwrap();
        let mut query = vec![0_u8; usize::from(u16::from_be_bytes(framed_length))];
        stream.read_exact(&mut query).unwrap();
        let response = answer_response(&query, "192.0.2.20".parse().unwrap(), 60);
        stream
            .write_all(&u16::try_from(response.len()).unwrap().to_be_bytes())
            .unwrap();
        stream.write_all(&response).unwrap();
    });
    let parts = spawn_configured_network(&classic_plan(address, 1_000, false)).unwrap();
    assert_eq!(
        lookup_v4(&parts, "truncated.test").unwrap(),
        vec!["192.0.2.20".parse::<IpAddr>().unwrap()]
    );
    let report = parts.owner.finish().unwrap();
    fixture.join().unwrap();
    assert_eq!(report.tcp_fallbacks(), 1);
}

#[test]
fn failed_tcp_retry_then_policy_fallback_are_counted_separately() {
    let (tcp, udp, first_address) = bind_udp_tcp_fixture().unwrap();
    tcp.set_nonblocking(true).unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let first_fixture = thread::spawn(move || {
        let mut udp_query = [0_u8; 512];
        let (length, peer) = udp.recv_from(&mut udp_query).unwrap();
        udp.send_to(&truncated_response(&udp_query[..length]), peer)
            .unwrap();
        let accept_deadline = Instant::now().checked_add(Duration::from_secs(2)).unwrap();
        let (mut stream, _) = loop {
            match tcp.accept() {
                Ok(connection) => break connection,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < accept_deadline);
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("TCP fixture accept failed: {error}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut framed_length = [0_u8; 2];
        stream.read_exact(&mut framed_length).unwrap();
        let mut query = vec![0_u8; usize::from(u16::from_be_bytes(framed_length))];
        stream.read_exact(&mut query).unwrap();
        // Closing without a response makes the bounded TCP retry fail and
        // leaves the policy layer responsible for selecting server two.
    });
    let second = UdpFixture::spawn(UdpBehavior::Answer {
        address: "198.51.100.26".parse().unwrap(),
        ttl: 60,
    });
    let plan = prepare_native_dns(&format!(
        r#"{{
            "ipStrategy": "ipv4Only",
            "resolvers": [
                {{
                    "tag": "first",
                    "type": "udp",
                    "server": {{"address": "{}", "port": {}}},
                    "retries": 0,
                    "timeoutSecs": 1
                }},
                {{
                    "tag": "second",
                    "type": "udp",
                    "server": {{"address": "{}", "port": {}}},
                    "retries": 0,
                    "timeoutSecs": 1
                }},
                {{
                    "tag": "fallback-group",
                    "type": "group",
                    "settings": {{"strategy": "fallback", "members": ["first", "second"]}}
                }}
            ],
            "final": "fallback-group"
        }}"#,
        first_address.ip(),
        first_address.port(),
        second.address.ip(),
        second.address.port(),
    ))
    .unwrap();
    let parts = spawn_configured_network(&plan).unwrap();
    assert_eq!(
        lookup_v4(&parts, "tcp-policy-fallback.test").unwrap(),
        vec!["198.51.100.26".parse::<IpAddr>().unwrap()]
    );
    let report = parts.owner.finish().unwrap();
    first_fixture.join().unwrap();
    assert_eq!(second.requests.load(Ordering::Acquire), 1);
    assert_eq!(report.tcp_fallbacks(), 1);
    assert_eq!(report.server_attempts(), 2);
    assert_eq!(report.policy_fallbacks(), 1);
    assert_eq!(report.cache_inserts(), 1);
}

#[test]
fn cancellation_interrupts_silent_tcp_fallback_without_cache_publication() {
    let (tcp, udp, address) = bind_udp_tcp_fixture().unwrap();
    tcp.set_nonblocking(true).unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let (accepted, accepted_receiver) = std_mpsc::sync_channel(1);
    let fixture = thread::spawn(move || {
        let mut udp_query = [0_u8; 512];
        let (length, peer) = udp.recv_from(&mut udp_query).unwrap();
        udp.send_to(&truncated_response(&udp_query[..length]), peer)
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let (mut stream, _) = loop {
            match tcp.accept() {
                Ok(connection) => break connection,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline);
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("TCP fixture accept failed: {error}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut framed_length = [0_u8; 2];
        stream.read_exact(&mut framed_length).unwrap();
        let mut query = vec![0_u8; usize::from(u16::from_be_bytes(framed_length))];
        stream.read_exact(&mut query).unwrap();
        accepted.send(()).unwrap();
        let mut byte = [0_u8; 1];
        assert_eq!(stream.read(&mut byte).unwrap(), 0);
    });

    let parts = spawn_configured_network(&classic_plan(address, 2_000, false)).unwrap();
    let resolver = parts.resolver.clone();
    let lookup = thread::spawn(move || {
        resolver.lookup(
            &DomainName::new("cancel-tcp.test").unwrap(),
            ResolveQuery::IPV4,
        )
    });
    accepted_receiver
        .recv_timeout(Duration::from_secs(1))
        .unwrap();
    let cancel_started = Instant::now();
    parts.owner.cancel();
    assert!(lookup.join().unwrap().is_err());
    assert!(
        cancel_started.elapsed() < CANCELLATION_BOUND + Duration::from_millis(250),
        "silent TCP fallback exceeded the cancellation publication bound"
    );
    let report = parts.owner.finish().unwrap();
    fixture.join().unwrap();
    assert_eq!(report.tcp_fallbacks(), 1);
    assert_eq!(report.cache_inserts(), 0);
    assert!(report.cancelled() >= 1);
}

#[test]
fn tcp_fallback_rejects_an_oversized_frame_before_allocating_its_body() {
    let (tcp, udp, address) = bind_udp_tcp_fixture().unwrap();
    tcp.set_nonblocking(true).unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let fixture = thread::spawn(move || {
        let mut udp_query = [0_u8; 512];
        let (length, peer) = udp.recv_from(&mut udp_query).unwrap();
        udp.send_to(&truncated_response(&udp_query[..length]), peer)
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let (mut stream, _) = loop {
            match tcp.accept() {
                Ok(connection) => break connection,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline);
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("TCP fixture accept failed: {error}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut framed_length = [0_u8; 2];
        stream.read_exact(&mut framed_length).unwrap();
        let mut query = vec![0_u8; usize::from(u16::from_be_bytes(framed_length))];
        stream.read_exact(&mut query).unwrap();
        let oversized = u16::try_from(MAX_DNS_MESSAGE_BYTES + 1).unwrap();
        stream.write_all(&oversized.to_be_bytes()).unwrap();
    });

    let parts = spawn_configured_network(&classic_plan(address, 1_000, false)).unwrap();
    let error = lookup_v4(&parts, "oversized-tcp.test").unwrap_err();
    assert!(error.to_string().contains("malformed"));
    let report = parts.owner.finish().unwrap();
    fixture.join().unwrap();
    assert_eq!(report.tcp_fallbacks(), 1);
    assert_eq!(report.lookups_failed(), 1);
    assert_eq!(report.cache_inserts(), 0);
}

#[test]
fn cancel_linearizes_before_paused_connected_socket_publication() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_address = listener.local_addr().unwrap();
    let (accepted, accepted_receiver) = std_mpsc::sync_channel(1);
    let peer = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        accepted.send(()).unwrap();
        let mut byte = [0_u8; 1];
        stream.read(&mut byte).unwrap()
    });
    let plan = hosts_plan(&[("unused.test", "127.0.0.1")]);
    let parts = spawn_configured_network(&plan).unwrap();
    let (publication_reached, publication_release) = pause_next_publication(&parts);
    let dialer = parts.dialer.clone();
    let dial = thread::spawn(move || {
        dialer.dial(&Destination::new(
            Network::Tcp,
            Host::Ip(target_address.ip()),
            target_address.port(),
        ))
    });
    accepted_receiver
        .recv_timeout(Duration::from_secs(1))
        .unwrap();
    publication_reached
        .recv_timeout(Duration::from_secs(1))
        .unwrap();

    parts.owner.cancel();
    publication_release.send(()).unwrap();
    assert!(dial.join().unwrap().is_err());
    assert_eq!(peer.join().unwrap(), 0);
    let report = parts.owner.finish().unwrap();
    assert_eq!(report.dials_succeeded(), 0);
    assert!(report.cancelled() >= 1);
}

#[test]
fn concurrent_finish_callers_join_once_and_share_the_report() {
    let plan = hosts_plan(&[("join.test", "127.0.0.1")]);
    let parts = spawn_configured_network(&plan).unwrap();
    let participants = 8;
    let barrier = Arc::new(Barrier::new(participants + 1));
    let mut joins = Vec::new();
    for _ in 0..participants {
        let owner = parts.owner.clone();
        let barrier = Arc::clone(&barrier);
        joins.push(thread::spawn(move || {
            barrier.wait();
            owner.finish()
        }));
    }
    barrier.wait();
    let reports = joins
        .into_iter()
        .map(|join| join.join().unwrap().unwrap())
        .collect::<Vec<_>>();
    assert!(reports.windows(2).all(|pair| pair[0] == pair[1]));
    assert!(lookup_v4(&parts, "join.test").is_err());
    assert_eq!(parts.owner.finish().unwrap(), reports[0]);
}

#[test]
fn domain_dial_hands_off_exact_socket_that_survives_cancel() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let peer = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut bytes = [0_u8; 5];
        stream.read_exact(&mut bytes).unwrap();
        bytes
    });
    let plan = hosts_plan(&[("dial.test", "127.0.0.1")]);
    let parts = spawn_configured_network(&plan).unwrap();
    let target = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("dial.test").unwrap()),
        port,
    );
    let mut stream = parts.dialer.dial(&target).unwrap();
    parts.owner.cancel();
    stream.write_all(b"hello").unwrap();
    assert_eq!(peer.join().unwrap(), *b"hello");
    let report = parts.owner.finish().unwrap();
    assert_eq!(report.dials_succeeded(), 1);
}

#[test]
fn configured_freedom_dial_uses_the_instance_platform_boundary() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let peer = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut bytes = [0_u8; 4];
        stream.read_exact(&mut bytes).unwrap();
        bytes
    });
    let plan = hosts_plan(&[("platform-dial.test", "127.0.0.1")]);
    let (policy, platform) = recording_platform(&[crate::PlatformNetworkPurpose::FreedomTcp]);
    let parts = spawn_configured_network_with_platform(&plan, platform.clone()).unwrap();
    let target = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("platform-dial.test").unwrap()),
        port,
    );

    let mut stream = parts.dialer.dial(&target).unwrap();
    stream.write_all(b"ping").unwrap();
    assert_eq!(peer.join().unwrap(), *b"ping");
    let report = parts.owner.finish().unwrap();

    assert_eq!(
        recorded_socket_events(&policy),
        vec![(
            1,
            crate::PlatformNetworkPurpose::FreedomTcp,
            crate::PlatformSocketKind::Tcp,
            crate::PlatformAddressFamily::Ipv4,
        )]
    );
    let platform_report = platform.report();
    assert_eq!(platform_report.sockets_created(), 1);
    assert_eq!(platform_report.policy_calls(), 1);
    assert_eq!(platform_report.sockets_protected(), 1);
    assert_eq!(platform_report.sockets_bound(), 1);
    assert_eq!(platform_report.connects_started(), 1);
    assert_eq!(platform_report.connects_completed(), 1);
    assert_eq!(platform_report.failures(), 0);
    assert_eq!(report.dials_succeeded(), 1);
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one ordered real-owner cache and late-publication scenario"
)]
fn network_scoped_configured_dns_partitions_cache_and_rejects_late_publication() {
    let answers = [
        "192.0.2.1".parse::<IpAddr>().unwrap(),
        "192.0.2.2".parse::<IpAddr>().unwrap(),
        "192.0.2.3".parse::<IpAddr>().unwrap(),
        "192.0.2.4".parse::<IpAddr>().unwrap(),
    ];
    let fixture = UdpFixture::spawn(UdpBehavior::Sequence {
        addresses: answers.to_vec(),
        ttl: 60,
    });
    let static_answer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 254));
    let plan = prepare_native_dns(&format!(
        r#"{{
            "ipStrategy": "ipv4Only",
            "resolvers": [
                {{
                    "tag": "local-hosts",
                    "type": "hosts",
                    "settings": {{"entries": {{"static-scope.test": "{static_answer}"}}}}
                }},
                {{
                    "tag": "udp",
                    "type": "udp",
                    "server": {{"address": "{}", "port": {}}},
                    "ipStrategy": "ipv4Only",
                    "timeoutSecs": 1
                }}
            ],
            "rules": [
                {{"when": {{"domain": ["static-scope.test"]}}, "action": {{"type": "route", "resolver": "local-hosts"}}}}
            ],
            "final": "udp"
        }}"#,
        fixture.address.ip(),
        fixture.address.port(),
    ))
    .unwrap();
    let authority = crate::NetworkAuthority::from_snapshot(crate::NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: 1,
        default_ipv4: Some(crate::PathId(1)),
        paths: vec![crate::NetworkPath::new(crate::PathId(1), None)],
        resolver_view: 1,
    })
    .unwrap();
    let platform = PlatformNetwork::default().with_network_authority(authority.clone());
    let parts = spawn_configured_network_with_platform(&plan, platform).unwrap();
    let cancel = CancellationToken::new();
    let lookup = |scope, domain: &str| {
        parts.resolver.lookup_with_context_scoped(
            &DomainName::new(domain).unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(2),
            &cancel,
            Some(scope),
        )
    };
    let scope_a = authority.resolver_scope();
    assert_eq!(
        lookup(scope_a, "cache-scope.test").unwrap(),
        vec![answers[0]]
    );
    assert_eq!(
        lookup(scope_a, "cache-scope.test").unwrap(),
        vec![answers[0]]
    );
    assert_eq!(fixture.requests.load(Ordering::Acquire), 1);
    assert_eq!(
        lookup(scope_a, "static-scope.test").unwrap(),
        vec![static_answer]
    );

    authority
        .apply_snapshot(crate::NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: 2,
            default_ipv4: Some(crate::PathId(1)),
            paths: vec![crate::NetworkPath::new(crate::PathId(1), None)],
            resolver_view: 2,
        })
        .unwrap();
    let scope_b = authority.resolver_scope();
    assert_eq!(
        lookup(scope_b, "cache-scope.test").unwrap(),
        vec![answers[1]]
    );
    assert_eq!(
        lookup(scope_b, "cache-scope.test").unwrap(),
        vec![answers[1]]
    );
    assert_eq!(fixture.requests.load(Ordering::Acquire), 2);

    let (reached, release) = pause_next_publication(&parts);
    let resolver = parts.resolver.clone();
    let request_cancel = cancel.clone();
    let late = thread::spawn(move || {
        resolver.lookup_with_context_scoped(
            &DomainName::new("late-scope.test").unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(2),
            &request_cancel,
            Some(scope_b),
        )
    });
    reached.recv_timeout(Duration::from_secs(1)).unwrap();
    authority
        .apply_snapshot(crate::NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: 3,
            default_ipv4: Some(crate::PathId(1)),
            paths: vec![crate::NetworkPath::new(crate::PathId(1), None)],
            resolver_view: 3,
        })
        .unwrap();
    *lock_recover(&parts.resolver.shared.publication_test_hook) = None;
    release.send(()).unwrap();
    assert!(late.join().unwrap().is_err());
    let scope_c = authority.resolver_scope();
    assert_eq!(
        lookup(scope_c, "late-scope.test").unwrap(),
        vec![answers[3]]
    );
    assert_eq!(fixture.requests.load(Ordering::Acquire), 4);

    assert_eq!(
        lookup(scope_c, "static-scope.test").unwrap(),
        vec![static_answer]
    );
    assert_eq!(fixture.requests.load(Ordering::Acquire), 4);
    let report = parts.owner.finish().unwrap();
    assert_eq!(report.cache_inserts(), 3);
    assert_eq!(report.cache_hits(), 2);
    assert_eq!(report.lookups_succeeded(), 7);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end DoT TLS config test verifying NTP time provider and dynamic trust roots"
)]
fn resolved_dot_tls_config_uses_ntp_time_provider_and_dynamic_trust_roots() {
    use rustls::pki_types::{CertificateDer, ServerName};
    use rustls::ClientConnection;

    fn make_ca_and_future_leaf(
        cn: &str,
        dns_name: &str,
    ) -> (String, CertificateDer<'static>, PrivateKeyDer<'static>) {
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.not_before = date_time_ymd(2020, 1, 1);
        ca_params.not_after = date_time_ymd(2050, 1, 1);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        let ca_key = KeyPair::generate().unwrap();
        let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
        let ca_b64 = <base64ct::Base64 as base64ct::Encoding>::encode_string(issuer.der().as_ref());
        let ca_pem = format!("-----BEGIN CERTIFICATE-----\n{ca_b64}\n-----END CERTIFICATE-----\n");

        let mut leaf_params = CertificateParams::new(vec![dns_name.to_owned()]).unwrap();
        leaf_params.not_before = date_time_ymd(2040, 1, 1);
        leaf_params.not_after = date_time_ymd(2040, 12, 31);
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
        (
            ca_pem,
            leaf_cert.der().clone(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        )
    }

    fn try_tls_handshake(
        client_cfg: &Arc<rustls::ClientConfig>,
        leaf_der: CertificateDer<'static>,
        leaf_key: PrivateKeyDer<'static>,
        host: &str,
    ) -> Result<(), rustls::Error> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![leaf_der], leaf_key)
                .unwrap(),
        );
        let mut client = ClientConnection::new(
            Arc::clone(client_cfg),
            ServerName::try_from(host.to_owned()).unwrap(),
        )
        .unwrap();
        let mut server = ServerConnection::new(server_cfg).unwrap();
        let mut buf = Vec::new();
        for _ in 0..32 {
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok(());
            }
            buf.clear();
            let _ = client.write_tls(&mut buf);
            if !buf.is_empty() {
                let mut cursor = std::io::Cursor::new(&buf);
                server.read_tls(&mut cursor).unwrap();
                server.process_new_packets()?;
            }
            buf.clear();
            let _ = server.write_tls(&mut buf);
            if !buf.is_empty() {
                let mut cursor = std::io::Cursor::new(&buf);
                client.read_tls(&mut cursor).unwrap();
                client.process_new_packets()?;
            }
        }
        assert!(!client.is_handshaking());
        Ok(())
    }

    let tmp_dir = std::env::temp_dir().join(format!(
        "weneed-dot-ntp-roots-{}",
        std::process::id()
    ));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let ca_file = tmp_dir.join("ca.pem");
    let (ca1_pem, leaf1_der, leaf1_key) = make_ca_and_future_leaf("DoT-CA-1", "dot.ntp.test");
    let (ca2_pem, leaf2_der, leaf2_key) = make_ca_and_future_leaf("DoT-CA-2", "dot.ntp.test");
    std::fs::write(&ca_file, &ca1_pem).unwrap();

    let cfg_json = serde_json::json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "ntp": {"enabled": true},
            "trust": {
                "store": "none",
                "caCertFiles": [ca_file.to_string_lossy()],
                "autoReload": true
            }
        },
        "dns": {
            "resolvers": [{"tag": "h", "type": "hosts", "settings": {"entries": {"a.test": "127.0.0.1"}}}],
            "final": "h"
        },
        "inbound": [{
            "tag": "s",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 18080},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan = weneed_config_adapter::load_core_config_json(&cfg_json.to_string()).unwrap();
    let reg = crate::live_reload::LiveReloadRegistry::new(plan.trust()).unwrap();
    reg.set_ntp_enabled(true);

    let empty_roots = Arc::new(RootCertStore::empty());
    let dot_cfg = super::build_resolved_dot_tls_config(Some(&reg), &empty_roots).unwrap();
    assert_eq!(dot_cfg.alpn_protocols, vec![b"dot".to_vec()]);

    // 1. Before NTP shift, 2040-valid leaf MUST fail verification (NotValidYet).
    assert!(
        try_tls_handshake(&dot_cfg, leaf1_der.clone(), leaf1_key.clone_key(), "dot.ntp.test")
            .is_err(),
        "future leaf must fail before NTP clock shifts into 2040"
    );

    // 2. Shift LiveReloadRegistry's NtpClock to 2040-06-15T00:00:00Z (unix secs 2_223_331_200).
    let target_2040_ms: i64 = 2_223_331_200_000;
    let offset_ms = target_2040_ms - weneed_platform_net::ntp_clock::system_now_unix_ms();
    reg.ntp_clock().apply_sample(offset_ms, target_2040_ms, 5);
    try_tls_handshake(&dot_cfg, leaf1_der, leaf1_key, "dot.ntp.test")
        .expect("DoT TLS config must use NtpTimeProvider and accept 2040 leaf after NTP shift");

    // 3. Hot-reload CA file to CA2; the SAME dot_cfg must dynamically trust Leaf2!
    assert!(
        try_tls_handshake(&dot_cfg, leaf2_der.clone(), leaf2_key.clone_key(), "dot.ntp.test")
            .is_err(),
        "Leaf2 must fail before CA2 is reloaded"
    );
    std::fs::write(&ca_file, &ca2_pem).unwrap();
    let _ = reg.poll_once();
    try_tls_handshake(&dot_cfg, leaf2_der, leaf2_key, "dot.ntp.test")
        .expect("DoT TLS config must dynamically verify Leaf2 after trust root hot-reload");

    // 4. Verify native DNS prepare wires SharedRouteEnv to LiveReloadRegistry's NtpClock.
    {
        let _scope = crate::live_reload::enter_prepare_scope(&reg);
        let prepared = super::prepare_dns_plan(plan.dns()).unwrap();
        let native = prepared.native.as_ref().unwrap();
        let env_now = native.plan.shared_route_env().current_unix_ms();
        assert!(
            (env_now - target_2040_ms).abs() < 60_000,
            "native DNS SharedRouteEnv must reflect NtpClock offset (got {env_now}, expected ~{target_2040_ms})"
        );
    }

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

mod network_resource {
    include!("../config_driven_dns_network_resource_tests.rs");
}
