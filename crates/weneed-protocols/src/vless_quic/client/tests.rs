// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{Ipv4Addr, UdpSocket};
use std::sync::Mutex as SyncMutex;
use std::sync::atomic::AtomicUsize;
use std::sync::mpsc as sync_channel;

use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::{
    NetworkAuthority, NetworkPath, NetworkSourceSnapshot, PathId, PlatformNetworkCoverage,
    PlatformNetworkPurpose, PlatformPolicyError, PlatformSocketDescriptor, PlatformSocketPolicy,
    PlatformSocketRef,
};

const HOST: Ipv4Addr = Ipv4Addr::LOCALHOST;
const NAME: &str = "quic.path.test";
const BOUND: Duration = Duration::from_secs(7);
// A real endpoint can drain for three PTOs after the dial and stream checks.
const DRAIN: Duration = Duration::from_secs(10);
const ROUND_TRIP: Duration = Duration::from_secs(25);

fn snapshot(sequence: u64, default: u64, retain_first: bool) -> NetworkSourceSnapshot {
    let mut paths = vec![NetworkPath::new(PathId(2), Some(HOST.into()))];
    if retain_first {
        paths.push(NetworkPath::new(PathId(1), Some(HOST.into())));
    }
    NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: sequence,
        default_ipv4: Some(PathId(default)),
        paths,
        resolver_view: sequence,
    }
}

#[derive(Default)]
struct Protected(SyncMutex<Vec<PathId>>);

impl PlatformSocketPolicy for Protected {
    fn requires_network_path(&self) -> bool {
        true
    }

    fn protect(
        &self,
        _: PlatformSocketDescriptor,
        _: PlatformSocketRef<'_>,
    ) -> Result<(), PlatformPolicyError> {
        panic!("QUIC protection requires an admitted path")
    }

    fn protect_with_path(
        &self,
        descriptor: PlatformSocketDescriptor,
        socket: PlatformSocketRef<'_>,
        path: Option<&NetworkPath>,
    ) -> Result<(), PlatformPolicyError> {
        assert_eq!(descriptor.purpose(), PlatformNetworkPurpose::VlessQuicUdp);
        assert!(
            socket
                .local_addr()
                .ok()
                .flatten()
                .is_none_or(|local| local.port() == 0)
        );
        assert_eq!(
            std::thread::current().name(),
            Some("weneed-quic-udp-prepare")
        );
        self.0.lock().unwrap().push(path.unwrap().id);
        Ok(())
    }
}

fn pair() -> (Client, quinn::Endpoint, Arc<Tasks>) {
    let generated = rcgen::generate_simple_self_signed(vec![NAME.to_owned()]).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(generated.cert.der().clone()).unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
    config.transport_config(Arc::new(transport_config(false)));
    let core_config = weneed_config_adapter::parse_native_config_json(
        r#"{
            "general":{"schema":{"major":1,"minor":0}},
            "inbound":[{"tag":"socks-in","protocol":"socks","listen":{"address":"127.0.0.1","port":1080}}],
            "outbound":[{
                "tag":"quic-out",
                "protocol":"vless",
                "server":{"address":"127.0.0.1","port":26411},
                "settings":{"uuid":"00000000-0000-0000-0000-000000000001"},
                "security":{"type":"tls","settings":{"serverName":"quic.path.test"}},
                "transport":{"type":"quic","settings":{"packetEncryption":"none","header":{"type":"none"}}}
            }],
            "route":{"final":"quic-out"}
        }"#,
    )
    .unwrap();
    let plan = core_config.outbounds()[0].stream().unwrap();
    let client = Client {
        config,
        name: NAME.to_owned(),
        protection: PacketProtection::new(plan.quic().unwrap()),
        parents: Mutex::new(Vec::new()),
        protocol: Protocol::Vless,
        #[cfg(feature = "transport-xhttp-h3")]
        native_xmux: None,
        #[cfg(feature = "transport-xhttp-h3")]
        hopping: None,
        quic_general: weneed_config_adapter::NativeQuicGeneralPlan::default(),
        max_streams_per_connection: 0,
        memory_cost: 0,
        ech: None,
        tls_meta: None,
    };
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![generated.cert.der().clone()],
            PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()).into(),
        )
        .unwrap();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let config =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()));
    let tasks = Arc::new(Tasks::new(Arc::new(Counters::default())));
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(config),
        UdpSocket::bind((HOST, 0)).unwrap(),
        tasks.clone(),
    )
    .unwrap();
    (client, endpoint, tasks)
}

async fn accept(endpoint: &quinn::Endpoint) -> quinn::Connection {
    endpoint.accept().await.unwrap().await.unwrap()
}

async fn accept_stream(client: &mut Stream, server: &quinn::Connection) -> Stream {
    client.write_all(b"hello").await.unwrap();
    let (send, recv) = server.accept_bi().await.unwrap();
    let mut peer = Stream::new(send, recv);
    let mut bytes = [0u8; 5];
    peer.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"hello");
    peer
}

async fn exchange(client: &mut Stream, server: &mut Stream) {
    client.write_all(b"ping").await.unwrap();
    let mut out = [0u8; 4];
    server.read_exact(&mut out).await.unwrap();
    assert_eq!(&out, b"ping");
    server.write_all(b"pong").await.unwrap();
    client.read_exact(&mut out).await.unwrap();
    assert_eq!(&out, b"pong");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_new_scope_uses_new_protected_parent_and_revocation_releases_old_socket() {
    tokio::time::timeout(ROUND_TRIP, async {
        let (client, endpoint, server_tasks) = pair();
        let listener_addr = endpoint.local_addr().unwrap();
        let authority = NetworkAuthority::from_snapshot(snapshot(1, 1, true)).unwrap();
        let policy = Arc::new(Protected::default());
        let platform = PlatformNetwork::new(
            policy.clone(),
            PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VlessQuicUdp),
        )
        .with_network_authority(authority.clone());
        let registry = ClientRegistry::new(4, 2);
        let cancel = CancellationToken::new();
        let mut dial = Dial {
            platform: &platform,
            remote: listener_addr,
            detour_domain: None,
            source: None,
            deadline: Instant::now() + BOUND,
            cancel: &cancel,
            scope: Some(authority.resolver_scope()),
        };
        let (first, upstream) = tokio::join!(client.dial(&registry, &dial), accept(&endpoint));
        let old_address = upstream.remote_address();
        let mut first = first.unwrap();
        assert_eq!(first.lease.path().id, PathId(1));
        let mut old_peer = accept_stream(&mut first.stream, &upstream).await;
        let mut sibling = client.dial(&registry, &dial).await.unwrap();
        let mut sibling_peer = accept_stream(&mut sibling.stream, &upstream).await;
        assert_eq!(first.lease.id(), sibling.lease.id());
        assert_eq!(registry.snapshot().connections_established, 1);
        exchange(&mut sibling.stream, &mut sibling_peer).await;
        drop(sibling);
        drop(sibling_peer);

        authority.apply_snapshot(snapshot(2, 2, true)).unwrap();
        exchange(&mut first.stream, &mut old_peer).await;
        let stale = client.dial(&registry, &dial).await.err().unwrap();
        assert_eq!(
            stale.kind,
            Kind::Platform(PlatformNetworkError::NetworkAdmission(
                NetworkAdmissionError::StaleResolverScope,
            ))
        );
        dial.scope = Some(authority.resolver_scope());
        let (second, next_upstream) =
            tokio::join!(client.dial(&registry, &dial), accept(&endpoint));
        let next_address = next_upstream.remote_address();
        let mut second = second.unwrap();
        assert_eq!(second.lease.path().id, PathId(2));
        let mut new_peer = accept_stream(&mut second.stream, &next_upstream).await;
        assert_ne!(old_address, next_address);
        assert_eq!(*policy.0.lock().unwrap(), [PathId(1), PathId(2)]);
        println!("QUIC UDP protect thread=weneed-quic-udp-prepare paths=1,2 (unbound)");

        authority.apply_snapshot(snapshot(3, 2, false)).unwrap();
        assert!(first.lease.is_cancelled());
        assert!(!second.lease.is_cancelled());
        assert!(first.stream.read_u8().await.is_err());
        drop(first);
        drop(old_peer);
        drop(upstream);
        while registry.snapshot().connections != 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        drop(UdpSocket::bind(old_address).unwrap());
        exchange(&mut second.stream, &mut new_peer).await;

        authority.stop();
        drop(second);
        registry.shutdown(DRAIN).await;
        assert!(registry.snapshot().clean(), "{:?}", registry.snapshot());
        assert_eq!(registry.snapshot().workers_joined, 2);
        assert_eq!(authority.snapshot().active_leases, 0);
        drop(UdpSocket::bind(next_address).unwrap());
        drop(new_peer);
        drop(next_upstream);
        server_tasks
            .close_endpoint(
                endpoint,
                0,
                Instant::now() + BOUND,
                true,
                std::future::pending(),
            )
            .await;
        assert!(server_tasks.counters.snapshot().clean());
        drop(UdpSocket::bind(listener_addr).unwrap());
    })
    .await
    .unwrap();
}

struct SlowProtect {
    entered: SyncMutex<Option<oneshot::Sender<String>>>,
    release: SyncMutex<sync_channel::Receiver<()>>,
    call: AtomicUsize,
    blocked_call: usize,
}

impl PlatformSocketPolicy for SlowProtect {
    fn protect(
        &self,
        descriptor: PlatformSocketDescriptor,
        socket: PlatformSocketRef<'_>,
    ) -> Result<(), PlatformPolicyError> {
        assert_eq!(descriptor.purpose(), PlatformNetworkPurpose::VlessQuicUdp);
        assert!(
            socket
                .local_addr()
                .ok()
                .flatten()
                .is_none_or(|local| local.port() == 0)
        );
        if self.call.fetch_add(1, Relaxed) != self.blocked_call {
            return Ok(());
        }
        let thread = std::thread::current().name().unwrap_or_default().to_owned();
        self.entered
            .lock()
            .unwrap()
            .take()
            .unwrap()
            .send(thread)
            .unwrap();
        self.release
            .lock()
            .unwrap()
            .recv_timeout(DRAIN)
            .unwrap();
        Ok(())
    }
}

#[tokio::test]
async fn quic_cancelled_protection_joins_worker_without_publishing_driver() {
    let (client, endpoint, server_tasks) = pair();
    let (announce, entered) = oneshot::channel();
    let (release, wait) = sync_channel::channel();
    let policy = Arc::new(SlowProtect {
        entered: SyncMutex::new(Some(announce)),
        release: SyncMutex::new(wait),
        call: AtomicUsize::new(0),
        blocked_call: 0,
    });
    let platform = PlatformNetwork::new(
        policy,
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VlessQuicUdp),
    );
    let registry = ClientRegistry::new(1, 1);
    let cancel = CancellationToken::new();
    let dial = Dial {
        platform: &platform,
        remote: endpoint.local_addr().unwrap(),
        detour_domain: None,
        source: None,
        deadline: Instant::now() + BOUND,
        cancel: &cancel,
        scope: None,
    };
    let pending = client.dial(&registry, &dial);
    tokio::pin!(pending);
    let worker = tokio::select! {
        result = &mut pending => panic!("dial completed before callback release: {:?}", result.err()),
        name = entered => name.unwrap(),
    };
    assert_eq!(worker, "weneed-quic-udp-prepare");
    cancel.cancel();
    let error = tokio::time::timeout(Duration::from_millis(250), &mut pending)
        .await
        .unwrap()
        .err()
        .unwrap();
    assert_eq!(error.kind, Kind::Cancelled);
    assert_eq!(registry.snapshot().tasks_started, 0);
    let stop = registry.shutdown(DRAIN);
    tokio::pin!(stop);
    tokio::select! {
        () = &mut stop => panic!("stop returned before its socket preparation worker"),
        () = tokio::time::sleep(Duration::from_millis(30)) => {}
    }
    release.send(()).unwrap();
    stop.await;
    assert!(registry.snapshot().clean());
    assert_eq!(registry.snapshot().workers_joined, 1);
    assert_eq!(registry.snapshot().tasks_started, 0);
    assert_eq!(platform.report().sockets_bound(), 0);
    assert_eq!(platform.network_authority().snapshot().active_leases, 0);
    println!("QUIC UDP callback cancelled before bind, late reply fenced, worker joined");
    server_tasks
        .close_endpoint(
            endpoint,
            0,
            Instant::now() + BOUND,
            true,
            std::future::pending(),
        )
        .await;
}

#[tokio::test]
async fn quic_reports_late_protect_and_joins_it_before_stop_returns() {
    tokio::time::timeout(BOUND, async {
        let (client, endpoint, server_tasks) = pair();
        let next = Client {
            config: client.config.clone(),
            name: client.name.clone(),
            protection: client.protection.clone(),
            parents: Mutex::new(Vec::new()),
            protocol: Protocol::Vless,
            #[cfg(feature = "transport-xhttp-h3")]
            native_xmux: None,
            #[cfg(feature = "transport-xhttp-h3")]
            hopping: None,
            quic_general: weneed_config_adapter::NativeQuicGeneralPlan::default(),
            max_streams_per_connection: 0,
            memory_cost: 0,
            ech: None,
            tls_meta: None,
        };
        let (announce, entered) = oneshot::channel();
        let (release, wait) = sync_channel::channel();
        let platform = PlatformNetwork::new(
            Arc::new(SlowProtect {
                entered: SyncMutex::new(Some(announce)),
                release: SyncMutex::new(wait),
                call: AtomicUsize::new(0),
                blocked_call: 1,
            }),
            PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VlessQuicUdp),
        );
        let registry = ClientRegistry::new(2, 2);
        let cancel = CancellationToken::new();
        let dial = Dial {
            platform: &platform,
            remote: endpoint.local_addr().unwrap(),
            detour_domain: None,
            source: None,
            deadline: Instant::now() + BOUND,
            cancel: &cancel,
            scope: None,
        };
        let (old, upstream) = tokio::join!(client.dial(&registry, &dial), accept(&endpoint));
        let mut old = old.unwrap();
        let local = upstream.remote_address();
        let mut peer = accept_stream(&mut old.stream, &upstream).await;
        let pending = next.dial(&registry, &dial);
        tokio::pin!(pending);
        tokio::select! {
            result = &mut pending => panic!("second dial returned before host release: {:?}", result.err()),
            thread = entered => assert_eq!(thread.unwrap(), "weneed-quic-udp-prepare"),
        }
        exchange(&mut old.stream, &mut peer).await;
        drop(old);
        let budget = Duration::from_millis(50);
        let stop = registry.shutdown(budget);
        tokio::pin!(stop);
        tokio::select! {
            biased;
            () = &mut stop => panic!("stop returned while the host still owned its callback"),
            () = async {
                // Keep the callback blocked across the original observation window.
                tokio::time::sleep(budget * 3).await;
                while !registry.snapshot().worker_budget_exceeded {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            } => {}
        }
        let during = registry.snapshot();
        assert!(during.worker_budget_exceeded, "{during:?}");
        assert!(during.workers_joined < during.workers_started);
        // Leave the second dial unpolled until after the callback exits.
        // Shutdown must fence the worker without relying on that waiter.
        release.send(()).unwrap();
        stop.await;
        let terminal = registry.snapshot();
        assert!(terminal.worker_budget_exceeded);
        assert_eq!(terminal.workers_joined, terminal.workers_started);
        assert_eq!(terminal.tasks_joined, terminal.tasks_started);
        assert_eq!(terminal.connections, 0);
        assert_eq!(terminal.connections_established, 1);
        assert_eq!(terminal.last_local_port, usize::from(local.port()));
        assert_eq!(platform.report().sockets_bound(), 1);
        assert_eq!(platform.network_authority().snapshot().active_leases, 0);
        assert_eq!(pending.await.err().unwrap().kind, Kind::Cancelled);
        drop(UdpSocket::bind(local).expect("the first QUIC carrier port was released"));
        println!("QUIC preparation exceeded the stop budget, joined after release, late bind fenced and prior UDP port rebound");
        drop(peer);
        drop(upstream);
        server_tasks.close_endpoint(endpoint, 0, Instant::now() + BOUND, true, std::future::pending()).await;
    }).await.unwrap();
}

#[tokio::test]
async fn g09_quic_client_evicts_and_retires_stale_parent_on_tls_auth_gen_and_expiry() {
    use std::sync::atomic::{AtomicU64, Ordering};

    tokio::time::timeout(ROUND_TRIP, async {
        let (client, endpoint, server_tasks) = pair();
        let tls_auth_gen = Arc::new(AtomicU64::new(1));
        let client_cert_gen = Arc::new(AtomicU64::new(1));
        let ntp = Arc::new(weneed_platform_net::NtpClock::new(true));
        let client = client.with_tls_meta(Some(crate::raw_tls_config::ClientTlsSessionTemplate {
            tls_auth_gen: Some(Arc::clone(&tls_auth_gen)),
            client_cert_gen: Some(Arc::clone(&client_cert_gen)),
            client_cert_resolver: None,
            static_client_leaf_der: None,
            ntp_clock: Some(Arc::clone(&ntp)),
        }));

        let platform = PlatformNetwork::default();
        let registry = ClientRegistry::new(4, 4);
        let cancel = CancellationToken::new();
        let dial = Dial {
            platform: &platform,
            remote: endpoint.local_addr().unwrap(),
            detour_domain: None,
            source: None,
            deadline: Instant::now() + BOUND,
            cancel: &cancel,
            scope: None,
        };

        // Positive: 1st & 2nd QUIC dials share the same QUIC parent (connections_established == 1).
        let (c1, srv1) = tokio::join!(client.dial(&registry, &dial), accept(&endpoint));
        let mut c1 = c1.unwrap();
        let mut p1 = accept_stream(&mut c1.stream, &srv1).await;
        exchange(&mut c1.stream, &mut p1).await;
        assert_eq!(registry.snapshot().connections_established, 1);

        let mut c2 = client.dial(&registry, &dial).await.unwrap();
        let mut p2 = accept_stream(&mut c2.stream, &srv1).await;
        exchange(&mut c2.stream, &mut p2).await;
        assert_eq!(
            registry.snapshot().connections_established,
            1,
            "fresh QUIC parent must be reused"
        );
        drop((c1, p1, c2, p2));

        // Negative 1: bump tls_auth_gen -> 3rd dial evicts stale parent 1 & establishes parent 2!
        tls_auth_gen.fetch_add(1, Ordering::AcqRel);
        let (c3, srv2) = tokio::join!(client.dial(&registry, &dial), accept(&endpoint));
        let mut c3 = c3.unwrap();
        let mut p3 = accept_stream(&mut c3.stream, &srv2).await;
        exchange(&mut c3.stream, &mut p3).await;
        assert_eq!(
            registry.snapshot().connections_established,
            2,
            "tls_auth_gen bump must evict stale QUIC parent and dial fresh"
        );
        drop((c3, p3));

        // Negative 2: bump client_cert_gen -> 4th dial evicts parent 2 & establishes parent 3!
        client_cert_gen.fetch_add(1, Ordering::AcqRel);
        let (c4, srv3) = tokio::join!(client.dial(&registry, &dial), accept(&endpoint));
        let mut c4 = c4.unwrap();
        let mut p4 = accept_stream(&mut c4.stream, &srv3).await;
        exchange(&mut c4.stream, &mut p4).await;
        assert_eq!(
            registry.snapshot().connections_established,
            3,
            "client_cert_gen bump must evict stale QUIC parent and dial fresh"
        );
        drop((c4, p4));

        // Negative 3: shift NTP clock far into year 4500 (past rcgen's 4096-01-01 default notAfter)
        // -> 5th dial detects expired peer cert notAfter and evicts parent 3!
        let year_4500_ms: i64 = 79_839_072_000_000;
        let offset = year_4500_ms - weneed_platform_net::ntp_clock::system_now_unix_ms();
        ntp.apply_sample(offset, year_4500_ms, 5);
        let (c5, srv4) = tokio::join!(client.dial(&registry, &dial), accept(&endpoint));
        // Parent 3 was evicted so a fresh parent 4 was established (rcgen self-signed verifier
        // here uses default system time, while guard checks NTP clock).
        let _c5 = c5;
        assert_eq!(
            registry.snapshot().connections_established,
            4,
            "NTP past peer cert notAfter must evict expired QUIC parent"
        );

        drop((srv1, srv2, srv3, srv4));
        registry.shutdown(DRAIN).await;
        assert_eq!(registry.snapshot().drain_timeouts, 0);
        server_tasks
            .close_endpoint(endpoint, 0, Instant::now() + BOUND, true, std::future::pending())
            .await;
    })
    .await
    .unwrap();
}
