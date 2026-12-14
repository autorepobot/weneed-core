// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::any::Any;
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::pki_types::PrivatePkcs8KeyDer;
use serde_json::json;
use tokio::sync::{Notify, watch};
use weneed_config_adapter::{NativeDnsServer, parse_native_config_json};
use weneed_platform_net::quic_memory_budget::QuicMemoryBudget;
use weneed_platform_net::{PlatformIoErrorKind, PlatformNetwork, PlatformNetworkError};
use weneed_reality_server_flight::CancellationToken;

use super::cache::AnswerCache;
use super::execution::{
    EndpointFailover, FamilyWork, QuestionWork, ServerDialExtra, ServerWork, execute_server_work,
    resolve_happy_eyeballs_plan,
};
use super::native;
use super::owner_state::CacheIdentitySeed;
use super::plan_types::{
    FamilyMask, PreparedDnsTransport, PreparedServer, PreparedServerAddress, PreparedServerFlags,
    QueryFamily,
};
use super::query_pipeline::build_dns_query;
use super::types_and_handles::SharedCounters;
use crate::hooks::{
    DnsQuicClient, DnsQuicDial, DnsQuicFailure, DnsQuicOperation, DnsQuicRegistry,
    DnsQuicRunFuture, DnsQuicStreamReservation,
};

const QUIC_CONN_COST: u64 = 1_048_576;

struct DummyQuicRegistry;

impl DnsQuicRegistry for DummyQuicRegistry {
    fn shutdown<'a>(&'a self, _grace: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async {})
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct TestQuicReservation {
    conn: quinn::Connection,
    _guard: weneed_platform_net::quic_memory_budget::QuicMemoryGuard,
}

impl DnsQuicStreamReservation for TestQuicReservation {
    fn connection(&self) -> &quinn::Connection {
        &self.conn
    }

    fn mark_opened(&mut self) {}

    fn record_doq_fin(&self, _received: bool) {}

    #[cfg(feature = "transport-xhttp-h3")]
    fn h3_sender(
        &self,
    ) -> Result<
        weneed_h3_transport::h3::client::SendRequest<
            weneed_h3_transport::h3_quinn::OpenStreams,
            bytes::Bytes,
        >,
        DnsQuicFailure,
    > {
        Err(DnsQuicFailure::Network)
    }
}

#[derive(Clone)]
enum MockEndpointBehavior {
    LocalUnreachable,
    HoldUntilCancelled {
        entered: Arc<Notify>,
        released: Arc<Notify>,
    },
    WaitThenConnect {
        wait_for: Arc<Notify>,
        live_addr: SocketAddr,
    },
    HoldBudgetThenFail {
        wait_for: Arc<Notify>,
        failure: DnsQuicFailure,
    },
    ConnectNow(SocketAddr),
}

struct MockDialRecord {
    remote: SocketAddr,
    is_staggered_probe: bool,
}

struct BudgetedMockDoqClient {
    budget: Arc<QuicMemoryBudget>,
    client_endpoint: quinn::Endpoint,
    behaviors: HashMap<SocketAddr, MockEndpointBehavior>,
    records: Arc<Mutex<Vec<MockDialRecord>>>,
    staggered_limit_hits: Arc<AtomicUsize>,
    staggered_limit_notify: Arc<Notify>,
}

impl BudgetedMockDoqClient {
    fn new(
        budget: Arc<QuicMemoryBudget>,
        client_endpoint: quinn::Endpoint,
        behaviors: HashMap<SocketAddr, MockEndpointBehavior>,
    ) -> Self {
        Self {
            budget,
            client_endpoint,
            behaviors,
            records: Arc::new(Mutex::new(Vec::new())),
            staggered_limit_hits: Arc::new(AtomicUsize::new(0)),
            staggered_limit_notify: Arc::new(Notify::new()),
        }
    }
}

struct NotifyOnDrop(Arc<Notify>);

impl Drop for NotifyOnDrop {
    fn drop(&mut self) {
        self.0.notify_waiters();
    }
}

impl DnsQuicClient for BudgetedMockDoqClient {
    fn run_with_parent<'a>(
        &'a self,
        _registry: &'a Arc<dyn DnsQuicRegistry>,
        dial: DnsQuicDial<'a>,
        operation: DnsQuicOperation<'a>,
    ) -> DnsQuicRunFuture<'a> {
        Box::pin(async move {
            let remote = dial.remote;
            let is_staggered = dial.is_staggered_probe;
            self.records
                .lock()
                .expect("lock dial records")
                .push(MockDialRecord {
                    remote,
                    is_staggered_probe: is_staggered,
                });

            let behavior = self
                .behaviors
                .get(&remote)
                .cloned()
                .unwrap_or(MockEndpointBehavior::LocalUnreachable);

            if matches!(behavior, MockEndpointBehavior::LocalUnreachable) {
                return Err(DnsQuicFailure::Platform(PlatformNetworkError::Connect {
                    kind: PlatformIoErrorKind::NetworkUnreachable,
                }));
            }

            let guard = match self.budget.reserve(QUIC_CONN_COST) {
                Ok(guard) => guard,
                Err(denial) => {
                    if is_staggered {
                        self.staggered_limit_hits.fetch_add(1, Ordering::AcqRel);
                        self.staggered_limit_notify.notify_waiters();
                    } else {
                        self.budget.record_rejection(denial, "doq", "client", "test");
                    }
                    return Err(DnsQuicFailure::Platform(
                        PlatformNetworkError::QuicMemoryLimit,
                    ));
                }
            };

            let live_addr = match behavior {
                MockEndpointBehavior::LocalUnreachable => {
                    return Err(DnsQuicFailure::Platform(PlatformNetworkError::Connect {
                        kind: PlatformIoErrorKind::NetworkUnreachable,
                    }));
                }
                MockEndpointBehavior::HoldUntilCancelled { entered, released } => {
                    let _release_signal = NotifyOnDrop(released);
                    let _guard_hold = guard;
                    entered.notify_waiters();
                    dial.cancel.cancelled().await;
                    return Err(DnsQuicFailure::Cancelled);
                }
                MockEndpointBehavior::WaitThenConnect {
                    wait_for,
                    live_addr,
                } => {
                    tokio::select! {
                        biased;
                        () = dial.cancel.cancelled() => return Err(DnsQuicFailure::Cancelled),
                        () = wait_for.notified() => live_addr,
                    }
                }
                MockEndpointBehavior::HoldBudgetThenFail { wait_for, failure } => {
                    let _guard_hold = guard;
                    tokio::select! {
                        biased;
                        () = dial.cancel.cancelled() => return Err(DnsQuicFailure::Cancelled),
                        () = wait_for.notified() => return Err(failure),
                    }
                }
                MockEndpointBehavior::ConnectNow(addr) => addr,
            };

            let conn = self
                .client_endpoint
                .connect(live_addr, "doq.happy.test")
                .map_err(|_| DnsQuicFailure::Network)?
                .await
                .map_err(|_| DnsQuicFailure::Network)?;
            let reservation = Box::new(TestQuicReservation {
                conn,
                _guard: guard,
            });
            Ok(operation(reservation).await)
        })
    }
}

fn build_doq_a_response(req: &[u8], answer_ip: Ipv4Addr) -> Vec<u8> {
    let mut pos = 12_usize;
    while let Some(&len) = req.get(pos) {
        pos += 1;
        if len == 0 {
            break;
        }
        pos += usize::from(len);
    }
    let q_end = (pos + 4).min(req.len());
    let mut out = Vec::with_capacity(q_end + 16);
    out.extend_from_slice(&[0, 0]);
    let rd = req.get(2).copied().unwrap_or(0) & 0x01;
    out.push(0x80 | rd);
    out.push(0x80);
    out.extend_from_slice(&1_u16.to_be_bytes());
    out.extend_from_slice(&1_u16.to_be_bytes());
    out.extend_from_slice(&0_u16.to_be_bytes());
    out.extend_from_slice(&0_u16.to_be_bytes());
    out.extend_from_slice(&req[12..q_end]);
    out.extend_from_slice(&[0xc0, 0x0c]);
    out.extend_from_slice(&1_u16.to_be_bytes());
    out.extend_from_slice(&1_u16.to_be_bytes());
    out.extend_from_slice(&60_u32.to_be_bytes());
    out.extend_from_slice(&4_u16.to_be_bytes());
    out.extend_from_slice(&answer_ip.octets());
    out
}

fn spawn_mini_doq_server(
    answer_ip: Ipv4Addr,
) -> (
    SocketAddr,
    quinn::Endpoint,
    CancellationToken,
    tokio::task::JoinHandle<()>,
) {
    let generated = rcgen::generate_simple_self_signed(vec!["doq.happy.test".to_owned()])
        .expect("generate doq test cert");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut srv_tls = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls 1.3")
        .with_no_client_auth()
        .with_single_cert(
            vec![generated.cert.der().clone()],
            PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()).into(),
        )
        .expect("server cert");
    srv_tls.alpn_protocols = vec![b"doq".to_vec()];
    let srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(srv_tls).expect("quinn server crypto"),
    ));
    let srv_endpoint = quinn::Endpoint::server(srv_cfg, (Ipv4Addr::LOCALHOST, 0).into())
        .expect("bind mini doq server");
    let srv_addr = srv_endpoint.local_addr().expect("doq server local addr");

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(generated.cert.der().clone())
        .expect("add root cert");
    let mut cli_tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls 1.3 client")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cli_tls.alpn_protocols = vec![b"doq".to_vec()];
    let cli_cfg = quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(cli_tls).expect("quinn client crypto"),
    ));
    let mut cli_endpoint =
        quinn::Endpoint::client((Ipv4Addr::LOCALHOST, 0).into()).expect("bind mini doq client");
    cli_endpoint.set_default_client_config(cli_cfg);

    let stop = CancellationToken::new();
    let stop_c = stop.clone();
    let task = tokio::spawn(async move {
        loop {
            let incoming = tokio::select! {
                () = stop_c.cancelled() => break,
                inc = srv_endpoint.accept() => match inc {
                    Some(inc) => inc,
                    None => break,
                },
            };
            let stop_conn = stop_c.clone();
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                loop {
                    let accepted = tokio::select! {
                        () = stop_conn.cancelled() => break,
                        res = conn.accept_bi() => match res {
                            Ok(pair) => pair,
                            Err(_) => break,
                        },
                    };
                    let (mut send, mut recv) = accepted;
                    tokio::spawn(async move {
                        let mut len_buf = [0_u8; 2];
                        if recv.read_exact(&mut len_buf).await.is_err() {
                            return;
                        }
                        let mut req = vec![0_u8; usize::from(u16::from_be_bytes(len_buf))];
                        if recv.read_exact(&mut req).await.is_err() {
                            return;
                        }
                        let resp = build_doq_a_response(&req, answer_ip);
                        let resp_len = u16::try_from(resp.len()).expect("dns response len fits u16");
                        if send.write_all(&resp_len.to_be_bytes()).await.is_err() {
                            return;
                        }
                        if send.write_all(&resp).await.is_err() {
                            return;
                        }
                        if send.finish().is_err() {}
                    });
                }
            });
        }
        srv_endpoint.close(0_u32.into(), b"");
    });

    (srv_addr, cli_endpoint, stop, task)
}

fn parse_native_dns_server(resolver_json: &serde_json::Value) -> NativeDnsServer {
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{"tag": "in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}}],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "dns": {
            "resolvers": [
                {"tag": "boot", "type": "hosts", "settings": {"entries": {"doq.happy.test": ["127.0.0.1"]}}},
                resolver_json
            ],
            "final": "r0"
        },
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).expect("parse native dns config");
    match plan
        .dns()
        .expect("dns plan")
        .native()
        .expect("native dns")
        .resolver(1)
    {
        weneed_config_adapter::NativeDnsResolverKind::Quic { server, .. } => server.clone(),
        other => panic!("expected quic resolver, got {other:?}"),
    }
}

fn build_doq_server_work(
    endpoints: &[SocketAddr],
    mock_client: Arc<BudgetedMockDoqClient>,
    native_server: NativeDnsServer,
) -> (ServerWork, PreparedServer) {
    let doq_client = Arc::new(native::doq::Client::for_test(
        mock_client,
        Arc::new(DummyQuicRegistry),
    ));
    let query = build_dns_query("example.test", QueryFamily::Ipv4, 0).expect("build dns query");
    let question = QuestionWork {
        query: Ok(query),
        retries: None,
        transport: PreparedDnsTransport::Doq,
        native_client: Some(native::Client::Doq(doq_client)),
        path_evidence: None,
        remote_dispatcher: None,
        remote_binding: None,
        doh: None,
        platform: PlatformNetwork::default(),
        network_cancellation: CancellationToken::new(),
        resolver_scope: None,
        random: None,
        edns_caps: None,
        extra: ServerDialExtra::default(),
    };
    let family = FamilyWork {
        family: QueryFamily::Ipv4,
        question,
        cache: super::execution::QueryCacheWork {
            domain: Box::from("example.test"),
            identity: CacheIdentitySeed::Literal {
                transport: PreparedDnsTransport::Doq,
            },
            policy_id: 0,
            disable_cache: true,
            cache_not_after: None,
            answer_cache: Arc::new(AnswerCache::new(8)),
            shared_queries: None,
            allow_optimistic: false,
            refresh: false,
            tls_auth_gen: None,
        },
        cache_negative: false,
    };
    let work = ServerWork {
        endpoints: Arc::from(endpoints),
        v4: Some(family),
        v6: None,
        records: None,
        endpoint_failover: EndpointFailover::General,
    };
    let server = PreparedServer {
        address: PreparedServerAddress::Domain {
            host: Box::from("doq.happy.test"),
            port: 853,
        },
        transport: PreparedDnsTransport::Doq,
        family_mask: FamilyMask(FamilyMask::IPV4),
        timeout: Duration::from_secs(5),
        retries: 0,
        policy_id: 0,
        routing_table: None,
        detour_index: None,
        unix_path: None,
        detour_domain: None,
        identity_digest: [0_u8; 32],
        trusted_peer: None,
        native_server: Some(native_server),
        domains: Arc::from([]),
        expected_ips: Arc::from([]),
        unexpected_ips: Arc::from([]),
        flags: PreparedServerFlags(0),
    };
    (work, server)
}

#[test]
fn doq_happy_eyeballs_defaults_cap_at_four_and_two_concurrent_while_preserving_overrides() {
    let endpoints: Vec<SocketAddr> = vec![
        "[2001:db8::1]:853".parse().expect("v6 1"),
        "[2001:db8::2]:853".parse().expect("v6 2"),
        "[2001:db8::3]:853".parse().expect("v6 3"),
        "198.51.100.1:853".parse().expect("v4 1"),
        "198.51.100.2:853".parse().expect("v4 2"),
        "198.51.100.3:853".parse().expect("v4 3"),
    ];

    let default_srv = parse_native_dns_server(&json!({
        "tag": "r0",
        "type": "quic",
        "server": {"address": "doq.happy.test", "port": 853},
        "dial": {"domainResolver": "boot"},
        "tls": {"serverName": "doq.happy.test"}
    }));
    let (quic_ordered, quic_params) =
        resolve_happy_eyeballs_plan(&endpoints, &default_srv, true).expect("default quic he");
    assert_eq!(quic_ordered.len(), 4);
    assert_eq!(
        quic_ordered,
        vec![endpoints[0], endpoints[3], endpoints[1], endpoints[4]]
    );
    assert_eq!(quic_params.delay_ms, 300);
    assert_eq!(quic_params.max_concurrent_try, 2);

    let (non_quic_ordered, non_quic_params) =
        resolve_happy_eyeballs_plan(&endpoints, &default_srv, false).expect("default non-quic he");
    assert_eq!(non_quic_ordered.len(), 6);
    assert_eq!(non_quic_params.delay_ms, 300);
    assert_eq!(non_quic_params.max_concurrent_try, 4);

    let disabled_srv = parse_native_dns_server(&json!({
        "tag": "r0",
        "type": "quic",
        "server": {"address": "doq.happy.test", "port": 853},
        "dial": {"domainResolver": "boot", "happyEyeballs": {"enabled": false}},
        "tls": {"serverName": "doq.happy.test"}
    }));
    assert!(resolve_happy_eyeballs_plan(&endpoints, &disabled_srv, true).is_none());

    let custom_srv = parse_native_dns_server(&json!({
        "tag": "r0",
        "type": "quic",
        "server": {"address": "doq.happy.test", "port": 853},
        "dial": {
            "domainResolver": "boot",
            "happyEyeballs": {"enabled": true, "delayMs": 90, "interleave": 1, "maxConcurrentTry": 3}
        },
        "tls": {"serverName": "doq.happy.test"}
    }));
    let (custom_ordered, custom_params) =
        resolve_happy_eyeballs_plan(&endpoints, &custom_srv, true).expect("custom quic he");
    assert_eq!(custom_ordered.len(), 6);
    assert_eq!(custom_params.delay_ms, 90);
    assert_eq!(custom_params.max_concurrent_try, 3);
}

#[tokio::test]
async fn doq_happy_eyeballs_immediate_local_unreachable_and_staggered_cancel_zero_leak() {
    let answer_ip = Ipv4Addr::new(198, 51, 100, 77);
    let (live_addr, cli_ep, srv_stop, srv_task) = spawn_mini_doq_server(answer_ip);
    let ep0: SocketAddr = "[2001:db8::10]:853".parse().expect("ep0");
    let ep1: SocketAddr = "198.51.100.10:853".parse().expect("ep1");

    // Part 1: immediate 0ms advance on local unreachable (stagger set to 60s to prove 0ms advance).
    let budget = QuicMemoryBudget::new(QUIC_CONN_COST * 2);
    let mut behaviors = HashMap::new();
    behaviors.insert(ep0, MockEndpointBehavior::LocalUnreachable);
    behaviors.insert(ep1, MockEndpointBehavior::ConnectNow(live_addr));
    let mock = Arc::new(BudgetedMockDoqClient::new(
        Arc::clone(&budget),
        cli_ep.clone(),
        behaviors,
    ));
    let long_stagger_srv = parse_native_dns_server(&json!({
        "tag": "r0",
        "type": "quic",
        "server": {"address": "doq.happy.test", "port": 853},
        "dial": {
            "domainResolver": "boot",
            "happyEyeballs": {"enabled": true, "delayMs": 60000, "interleave": 1, "maxConcurrentTry": 2}
        },
        "tls": {"serverName": "doq.happy.test"}
    }));
    let (work, server) = build_doq_server_work(&[ep0, ep1], Arc::clone(&mock), long_stagger_srv);
    let (_tx, cancel_rx) = watch::channel(false);
    let outcome = tokio::time::timeout(
        Duration::from_secs(10),
        execute_server_work(
            work,
            server,
            Instant::now() + Duration::from_secs(8),
            cancel_rx,
            Arc::new(SharedCounters::default()),
        ),
    )
    .await
    .expect("0ms local-unreachable failover must not wait for 60s stagger");
    assert_eq!(outcome.result, Ok(vec![IpAddr::V4(answer_ip)]));
    assert_eq!(budget.used_bytes(), 0);
    assert_eq!(budget.snapshot().rejected_total, 0);

    // Part 2: 300ms stagger launches ep1 while ep0 hangs; ep1 wins and cancels ep0 with 0 budget leak.
    let entered = Arc::new(Notify::new());
    let released = Arc::new(Notify::new());
    let mut behaviors2 = HashMap::new();
    behaviors2.insert(
        ep0,
        MockEndpointBehavior::HoldUntilCancelled {
            entered: Arc::clone(&entered),
            released: Arc::clone(&released),
        },
    );
    behaviors2.insert(ep1, MockEndpointBehavior::ConnectNow(live_addr));
    let mock2 = Arc::new(BudgetedMockDoqClient::new(
        Arc::clone(&budget),
        cli_ep.clone(),
        behaviors2,
    ));
    let default_srv = parse_native_dns_server(&json!({
        "tag": "r0",
        "type": "quic",
        "server": {"address": "doq.happy.test", "port": 853},
        "dial": {"domainResolver": "boot"},
        "tls": {"serverName": "doq.happy.test"}
    }));
    let (work2, server2) = build_doq_server_work(&[ep0, ep1], Arc::clone(&mock2), default_srv);
    let (_tx2, cancel_rx2) = watch::channel(false);
    let outcome2 = tokio::time::timeout(
        Duration::from_secs(15),
        execute_server_work(
            work2,
            server2,
            Instant::now() + Duration::from_secs(12),
            cancel_rx2,
            Arc::new(SharedCounters::default()),
        ),
    )
    .await
    .expect("staggered DoQ race timed out");
    assert_eq!(outcome2.result, Ok(vec![IpAddr::V4(answer_ip)]));
    assert_eq!(budget.used_bytes(), 0);
    assert_eq!(budget.snapshot().rejected_total, 0);
    {
        let records = mock2.records.lock().expect("lock records");
        assert_eq!(records.len(), 2);
        assert!(!records[0].is_staggered_probe);
        assert!(records[1].is_staggered_probe);
    }

    cli_ep.close(0_u32.into(), b"");
    srv_stop.cancel();
    let _join_res = srv_task.await;
}

#[tokio::test]
async fn doq_happy_eyeballs_memory_limit_degrades_to_serial_and_lets_primary_succeed() {
    let answer_ip = Ipv4Addr::new(198, 51, 100, 81);
    let (live_addr, cli_ep, srv_stop, srv_task) = spawn_mini_doq_server(answer_ip);
    let ep0: SocketAddr = "[2001:db8::20]:853".parse().expect("ep0");
    let ep1: SocketAddr = "198.51.100.20:853".parse().expect("ep1");
    let ep2: SocketAddr = "[2001:db8::21]:853".parse().expect("ep2");

    // Budget fits exactly ONE QUIC connection. Hold ep0 causally until ep1's staggered probe
    // hits QuicMemoryLimit and degrades concurrency to serial, then let ep0 complete and win.
    let budget = QuicMemoryBudget::new(QUIC_CONN_COST);
    let release_primary = Arc::new(Notify::new());
    let mut behaviors = HashMap::new();
    behaviors.insert(
        ep0,
        MockEndpointBehavior::WaitThenConnect {
            wait_for: Arc::clone(&release_primary),
            live_addr,
        },
    );
    behaviors.insert(ep1, MockEndpointBehavior::ConnectNow(live_addr));
    behaviors.insert(ep2, MockEndpointBehavior::ConnectNow(live_addr));
    let mock = Arc::new(BudgetedMockDoqClient::new(
        Arc::clone(&budget),
        cli_ep.clone(),
        behaviors,
    ));
    let limit_notify = Arc::clone(&mock.staggered_limit_notify);
    let release_task = tokio::spawn(async move {
        limit_notify.notified().await;
        release_primary.notify_waiters();
    });
    let default_srv = parse_native_dns_server(&json!({
        "tag": "r0",
        "type": "quic",
        "server": {"address": "doq.happy.test", "port": 853},
        "dial": {"domainResolver": "boot"},
        "tls": {"serverName": "doq.happy.test"}
    }));
    let (work, server) =
        build_doq_server_work(&[ep0, ep1, ep2], Arc::clone(&mock), default_srv);
    let (_tx, cancel_rx) = watch::channel(false);
    let outcome = tokio::time::timeout(
        Duration::from_secs(15),
        execute_server_work(
            work,
            server,
            Instant::now() + Duration::from_secs(12),
            cancel_rx,
            Arc::new(SharedCounters::default()),
        ),
    )
    .await
    .expect("DoQ serial degradation primary-win test timed out");

    let _release_join = release_task.await;
    assert_eq!(outcome.result, Ok(vec![IpAddr::V4(answer_ip)]));
    assert_eq!(mock.staggered_limit_hits.load(Ordering::Acquire), 1);
    assert_eq!(budget.snapshot().rejected_total, 0);
    assert_eq!(budget.used_bytes(), 0);
    {
        let records = mock.records.lock().expect("lock records");
        assert_eq!(records.len(), 2, "must not launch ep2 after degrading to serial");
        assert_eq!(records[0].remote, ep0);
        assert!(!records[0].is_staggered_probe);
        assert_eq!(records[1].remote, ep1);
        assert!(records[1].is_staggered_probe);
    }

    cli_ep.close(0_u32.into(), b"");
    srv_stop.cancel();
    let _join_res = srv_task.await;
}

#[tokio::test]
async fn doq_happy_eyeballs_memory_limit_serial_fallback_retries_queued_candidate_after_primary_fails()
{
    let answer_ip = Ipv4Addr::new(198, 51, 100, 82);
    let (live_addr, cli_ep, srv_stop, srv_task) = spawn_mini_doq_server(answer_ip);
    let ep0: SocketAddr = "[2001:db8::30]:853".parse().expect("ep0");
    let ep1: SocketAddr = "198.51.100.30:853".parse().expect("ep1");

    // Budget fits exactly ONE QUIC connection. ep0 holds the 1x guard until ep1's staggered
    // probe hits QuicMemoryLimit and degrades to serial, then ep0 fails and releases its guard
    // so ep1 is retried serially (is_staggered_probe == false) and succeeds.
    let budget = QuicMemoryBudget::new(QUIC_CONN_COST);
    let release_primary = Arc::new(Notify::new());
    let mut behaviors = HashMap::new();
    behaviors.insert(
        ep0,
        MockEndpointBehavior::HoldBudgetThenFail {
            wait_for: Arc::clone(&release_primary),
            failure: DnsQuicFailure::Network,
        },
    );
    behaviors.insert(ep1, MockEndpointBehavior::ConnectNow(live_addr));
    let mock = Arc::new(BudgetedMockDoqClient::new(
        Arc::clone(&budget),
        cli_ep.clone(),
        behaviors,
    ));
    let limit_notify = Arc::clone(&mock.staggered_limit_notify);
    let release_task = tokio::spawn(async move {
        limit_notify.notified().await;
        release_primary.notify_waiters();
    });

    let default_srv = parse_native_dns_server(&json!({
        "tag": "r0",
        "type": "quic",
        "server": {"address": "doq.happy.test", "port": 853},
        "dial": {"domainResolver": "boot"},
        "tls": {"serverName": "doq.happy.test"}
    }));
    let (work, server) = build_doq_server_work(&[ep0, ep1], Arc::clone(&mock), default_srv);
    let (_tx, cancel_rx) = watch::channel(false);
    let outcome = tokio::time::timeout(
        Duration::from_secs(15),
        execute_server_work(
            work,
            server,
            Instant::now() + Duration::from_secs(12),
            cancel_rx,
            Arc::new(SharedCounters::default()),
        ),
    )
    .await
    .expect("DoQ serial fallback retry test timed out");

    let _release_join = release_task.await;
    assert_eq!(outcome.result, Ok(vec![IpAddr::V4(answer_ip)]));
    assert_eq!(mock.staggered_limit_hits.load(Ordering::Acquire), 1);
    assert_eq!(budget.snapshot().rejected_total, 0);
    assert_eq!(budget.used_bytes(), 0);
    {
        let records = mock.records.lock().expect("lock records");
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].remote, ep0);
        assert!(!records[0].is_staggered_probe);
        assert_eq!(records[1].remote, ep1);
        assert!(records[1].is_staggered_probe);
        assert_eq!(records[2].remote, ep1);
        assert!(!records[2].is_staggered_probe);
    }

    cli_ep.close(0_u32.into(), b"");
    srv_stop.cancel();
    let _join_res = srv_task.await;
}
