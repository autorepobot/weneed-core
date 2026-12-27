// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{Ipv4Addr, UdpSocket};
use std::sync::Mutex as SyncMutex;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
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
    pair_with_alpn(b"h2")
}

fn pair_with_alpn(alpn: &[u8]) -> (Client, quinn::Endpoint, Arc<Tasks>) {
    let generated = rcgen::generate_simple_self_signed(vec![NAME.to_owned()]).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(generated.cert.der().clone()).unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![alpn.to_vec()];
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
        dns_pool: DnsPoolState::default(),
        windows: Arc::default(),
        protocol: Protocol::Vless { automatic_keep_alive: true },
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
    tls.alpn_protocols = vec![alpn.to_vec()];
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

#[tokio::test]
async fn peer_close_evicts_only_its_own_pooled_session_without_another_lookup() {
    exercise_pooled_replacement(2).await;
}

#[tokio::test]
async fn turnover_pooled_session_can_replace_a_closed_peer_under_one_window() {
    exercise_pooled_replacement(1).await;
}

async fn exercise_pooled_replacement(windows: u64) {
    use weneed_quic_transport::QuicMemoryBudget;
    use weneed_quic_transport::runtime::{SessionIo, SessionPool};

    let (client, endpoint, tasks) = pair();
    let pool = SessionPool::new();
    let authority = NetworkAuthority::default();
    let memory = QuicMemoryBudget::new(windows);
    let cancel = CancellationToken::new();
    let remote = endpoint.local_addr().unwrap();
    let dial = async || {
        let config = client.config.clone();
        let lease = authority
            .commit_candidate(authority.begin_candidate().unwrap())
            .unwrap();
        let budget = Arc::clone(&memory);
        let acquire = pool.acquire::<_, VlessRawFailure>(
            Instant::now() + DRAIN,
            &cancel,
            |_| None,
            move |drivers, resources| async move {
                resources.reserve_window(&budget, 1, "test", "pooled").await?;
                let socket = UdpSocket::bind((HOST, 0)).unwrap();
                let endpoint =
                    quinn::Endpoint::new(quinn::EndpointConfig::default(), None, socket, drivers)
                        .unwrap();
                let conn = endpoint
                    .connect_with(config, remote, NAME)
                    .unwrap()
                    .await
                    .unwrap();
                let session = Arc::new(conn.clone());
                let io = SessionIo {
                    endpoint,
                    conn,
                    code: 0,
                    released: CancellationToken::new(),
                    lease,
                    resources,
                    drivers: None,
                };
                Ok((session, io))
            },
        );
        let (session, peer) = tokio::join!(acquire, accept(&endpoint));
        (session.unwrap(), peer)
    };
    tokio::time::timeout(ROUND_TRIP, async {
        let (old, first) = dial().await;
        if windows == 1 {
            first.close(0u32.into(), b"");
            old.closed().await;
        }
        let (new, second) = dial().await;
        assert!(memory.used_bytes() <= windows);
        let weak = Arc::downgrade(&old);
        drop(old);
        if windows == 2 {
            first.close(0u32.into(), b"");
        }
        while weak.strong_count() != 0 || memory.used_bytes() != 1 {
            tokio::task::yield_now().await;
        }
        assert_eq!(Arc::strong_count(&new), 2);
        assert!(new.close_reason().is_none());
        let remaining = Arc::downgrade(&new);
        drop(new);
        second.close(0u32.into(), b"");
        while remaining.strong_count() != 0 || memory.used_bytes() != 0 {
            tokio::task::yield_now().await;
        }
        pool.shutdown(Instant::now() + DRAIN).await;
        let released = pool.snapshot();
        assert!(released.clean(), "{released:?}");
        assert_eq!(released.connections_established, 2);
        assert_eq!(authority.snapshot().active_leases, 0);
    })
    .await
    .unwrap();
    tasks
        .close_endpoint(
            endpoint,
            0,
            Instant::now() + DRAIN,
            true,
            std::future::pending(),
        )
        .await;
}

#[tokio::test]
async fn ech_cancelled_during_admission_or_handshake_releases_the_gate() {
    use weneed_tls_certs::ech_client::{EchPairRole, PreparedClientEch, SharedMainEchIdentity};
    let silent = tokio::net::UdpSocket::bind((HOST, 0)).await.unwrap();
    let (mut client, endpoint, tasks) = pair();
    let platform = PlatformNetwork::default();
    let base = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    for blocked in [true, false] {
        let gate = SharedMainEchIdentity::new();
        client.ech = Some(QuicEchConfig {
            prepared_ech: PreparedClientEch::gate_only(EchPairRole::Main(gate.clone())),
            base_tls: Arc::new(base.clone()),
            transport: Arc::new(transport_config(false)),
            mode: QuicEchMode::Quic,
        });
        let registry = ClientRegistry::new(1, 1);
        let held = if blocked {
            let ParentCapacity { live, transport } = registry.reserve_capacity().await.unwrap();
            drop(live);
            Some(transport)
        } else {
            None
        };
        let cancel = CancellationToken::new();
        let dial = Dial {
            platform: &platform,
            remote: silent.local_addr().unwrap(),
            detour_domain: None,
            source: None,
            deadline: Instant::now() + ROUND_TRIP,
            cancel: &cancel,
            scope: None,
        };
        let mut pending = Box::pin(client.dial(&registry, &dial));
        let mut data = [0; 4096];
        tokio::select! {
            biased;
            _ = &mut pending => panic!("unexpected dial completion"),
            () = async {
                if blocked {
                    while registry.snapshot().retirement_waits == 0 { tokio::task::yield_now().await; }
                } else {
                    silent.recv_from(&mut data).await.unwrap();
                }
            } => {}
            () = tokio::time::sleep(BOUND) => panic!("dial failed to reach cancellation point"),
        }
        if blocked {
            registry.shutdown(DRAIN).await;
        } else {
            cancel.cancel();
        }
        assert_eq!(pending.await.err().unwrap().kind, Kind::Cancelled);
        assert!(
            !tokio::time::timeout(BOUND, gate.wait_check_download_async(None, dial.deadline))
                .await
                .unwrap()
        );
        drop(held);
        registry.shutdown(DRAIN).await;
        assert!(registry.snapshot().clean());
    }
    tasks
        .close_endpoint(
            endpoint,
            0,
            Instant::now() + DRAIN,
            true,
            std::future::pending(),
        )
        .await;
}

#[tokio::test]
async fn window_budget_outlives_the_parent_until_driver_completion() {
    tokio::time::timeout(ROUND_TRIP, async {
        let (mut client, server, server_tasks) = pair();
        client.memory_cost = 8;
        let registry = ClientRegistry::new(2, 1).with_memory_budget(8);
        let platform = PlatformNetwork::default();
        let authority = platform.network_authority();
        let lease = authority
            .commit_candidate(authority.begin_candidate().unwrap())
            .unwrap();
        let drivers = Arc::new(Tasks::new(Arc::clone(registry.tasks.counters())));
        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            UdpSocket::bind((HOST, 0)).unwrap(),
            drivers.clone(),
        )
        .unwrap();
        let port = endpoint.local_addr().unwrap().port();
        let (release, parked) = oneshot::channel();
        drivers.spawn(async move {
            parked.await.unwrap();
        });
        let socket = ClientSocket {
            endpoint,
            port,
            lease,
            socket: None,
            #[cfg(feature = "transport-xhttp-h3")]
            _hopping_guard: None,
        };
        let cancel = CancellationToken::new();
        let dial = Dial {
            platform: &platform,
            remote: server.local_addr().unwrap(),
            source: None,
            detour_domain: None,
            deadline: Instant::now() + DRAIN,
            cancel: &cancel,
            scope: None,
        };
        let ready = registry
            .launch(ParentLaunchArgs {
                dial: &dial,
                client: &client,
                quinn_config: &client.config,
                transport: ParentTransport::Dedicated { socket, drivers },
                capacity: registry.reserve_capacity().await.unwrap(),
                memory_guard: registry.memory_budget.try_reserve(8),
                #[cfg(feature = "transport-xhttp-h3")]
                xmux: None,
                #[cfg(feature = "transport-xhttp-h3")]
                shared_sender: None,
            })
            .unwrap();
        let (result, peer) = tokio::join!(ready, accept(&server));
        let parent = result
            .unwrap()
            .unwrap_or_else(|err| panic!("dial failed: {:?}", err.error.kind));
        let weak = Arc::downgrade(&parent);
        parent.conn.close(0u32.into(), b"");
        drop(parent);
        while weak.strong_count() != 0 || registry.snapshot().retiring_connections == 0 {
            tokio::task::yield_now().await;
        }
        assert_eq!(registry.capacity.available_permits(), 1);
        assert_eq!(registry.memory_budget.used_bytes(), 8);
        let mut unrelated = CapacityRequest::default();
        assert!(registry.reserve_window(8, &mut unrelated).is_err());
        assert!(unrelated.wait_window.is_none());
        let receipt = check_turnover_while_driver_is_parked(&client, &registry, &dial).await;
        drop(receipt);
        check_window_deadline_and_competing_reservation(&client, &registry, &dial, release).await;
        assert_eq!(registry.memory_budget.used_bytes(), 0);
        registry.shutdown(DRAIN).await;
        assert_eq!(registry.memory_budget.used_bytes(), 0);
        let terminal = registry.snapshot();
        assert!(terminal.clean(), "{terminal:?}");
        assert_eq!(terminal.sockets_opened, 1, "{terminal:?}");
        assert_eq!(terminal.sockets_closed, 1, "{terminal:?}");
        drop(peer);
        server_tasks
            .close_endpoint(
                server,
                0,
                Instant::now() + DRAIN,
                true,
                std::future::pending(),
            )
            .await;
        let server_terminal = server_tasks.counters().snapshot();
        assert!(server_terminal.clean(), "{server_terminal:?}");
        assert_eq!(server_terminal.sockets_opened, 1, "{server_terminal:?}");
        assert_eq!(server_terminal.sockets_closed, 1, "{server_terminal:?}");
    })
    .await
    .unwrap();
}

async fn check_window_deadline_and_competing_reservation(
    client: &Client,
    registry: &ClientRegistry,
    dial: &Dial<'_>,
    release: oneshot::Sender<()>,
) {
    let expiring = Dial {
        platform: dial.platform,
        remote: dial.remote,
        detour_domain: None,
        source: None,
        deadline: Instant::now() + Duration::from_secs(1),
        cancel: dial.cancel,
        scope: dial.scope,
    };
    let budget = &registry.memory_budget;
    let timed_out = client.dial(registry, &expiring).await.err().unwrap();
    assert_eq!(timed_out.kind, Kind::Deadline);
    assert_eq!(budget.snapshot().budget_waits_total, 2);
    assert_eq!(budget.snapshot().rejected_total, 0);

    // Park this future until the predecessor has refunded its window, then
    // let an unrelated connection take the allowance before polling again.
    let mut waiting = Box::pin(client.dial(registry, dial));
    tokio::select! {
        biased;
        _ = &mut waiting => panic!("replacement escaped a live driver"),
        () = async {
            while budget.snapshot().budget_waits_total != 3 {
                tokio::task::yield_now().await;
            }
        } => {}
    }
    release.send(()).unwrap();
    while budget.used_bytes() != 0 {
        tokio::task::yield_now().await;
    }
    let _competitor = budget.try_reserve(client.memory_cost).unwrap();
    let denied = waiting.await.err().unwrap();
    assert_eq!(denied.kind, Kind::Platform(PlatformNetworkError::QuicMemoryLimit));
    assert_eq!(budget.snapshot().rejected_total, 1);
}

async fn check_turnover_while_driver_is_parked(
    client: &Client,
    registry: &ClientRegistry,
    dial: &Dial<'_>,
) -> oneshot::Receiver<()> {
    let claim = |client: &Client, dial: &Dial<'_>| {
        let mut request = CapacityRequest::default();
        assert!(!registry.has_window_room(client.memory_cost));
        registry.claim_replacement(client, dial, &mut request);
        request.wait_window
    };
    let mut other_route = Dial {
        platform: dial.platform,
        remote: dial.remote,
        detour_domain: None,
        source: Some(HOST.into()),
        deadline: dial.deadline,
        cancel: dial.cancel,
        scope: dial.scope,
    };
    assert!(claim(client, &other_route).is_none());
    let stranger = ClientRegistry::new(2, 1)
        .with_shared_memory_budget(Arc::clone(&registry.memory_budget));
    assert!(!stranger.claim_replacement(client, dial, &mut CapacityRequest::default()));
    other_route.source = None;
    registry.memory_budget.set_limit_bytes(4);
    assert!(claim(client, dial).is_none());
    registry.memory_budget.set_limit_bytes(8);

    let interrupt = CancellationToken::new();
    other_route.cancel = &interrupt;
    let mut waiting = Box::pin(client.dial(registry, &other_route));
    tokio::select! {
        biased;
        _ = &mut waiting => panic!("replacement escaped a live driver"),
        () = async {
            while registry.snapshot().retirement_waits == 0 {
                tokio::task::yield_now().await;
            }
        } => {}
    }
    assert!(client.parent_list().try_lock().is_ok());
    assert_eq!(registry.capacity.available_permits(), 1);
    assert_eq!(registry.live_capacity.available_permits(), 2);
    assert_eq!(registry.memory_budget.used_bytes(), 8);
    assert!(claim(client, dial).is_none(), "two waiters claimed one window");
    interrupt.cancel();
    assert_eq!(waiting.await.err().unwrap().kind, Kind::Cancelled);
    assert_eq!(registry.memory_budget.snapshot().budget_waits_total, 1);
    assert_eq!(registry.memory_budget.snapshot().rejected_total, 0);
    let mut next = claim(client, dial).expect("cancelled claimant kept the receipt");
    assert_eq!(next.try_recv(), Err(oneshot::error::TryRecvError::Empty));
    assert!(registry.memory_budget.try_reserve(1).is_none());
    next
}

#[tokio::test]
async fn window_budget_refuses_unrelated_users_and_only_accepts_its_own_receipt() {
    let registry = ClientRegistry::new(2, 1).with_memory_budget(8);
    let mut request = CapacityRequest::default();
    let first = registry.reserve_window(8, &mut request).unwrap();
    let mut stranger = CapacityRequest::default();
    assert!(registry.reserve_window(8, &mut stranger).is_err());
    assert!(stranger.wait_window.is_none());
    let (done, released) = oneshot::channel();
    request.previous = Some(released);
    assert!(registry.reserve_window(8, &mut request).is_err());
    let mut waiting = request.wait_window.take().unwrap();
    assert_eq!(waiting.try_recv(), Err(oneshot::error::TryRecvError::Empty));
    assert_eq!(registry.memory_budget.used_bytes(), 8);
    drop(first);
    done.send(()).unwrap();
    waiting.await.unwrap();
    let next = registry.reserve_window(8, &mut request).unwrap();
    registry.memory_budget.set_limit_bytes(4);
    let (_done, released) = oneshot::channel();
    request.previous = Some(released);
    assert!(registry.reserve_window(8, &mut request).is_err());
    assert!(request.wait_window.is_none());
    drop(next);
    assert_eq!(registry.memory_budget.used_bytes(), 0);
}

#[cfg(feature = "transport-xhttp-h3")]
#[tokio::test]
async fn failed_handshake_waiting_for_h3_settings_releases_the_window_after_cleanup() {
    tokio::time::timeout(ROUND_TRIP, async {
        let (mut client, endpoint, tasks) = pair_with_alpn(b"h3");
        client.protocol = Protocol::Http3;
        client.memory_cost = 8;
        let registry = ClientRegistry::new(2, 1).with_memory_budget(8);
        let platform = PlatformNetwork::default();
        let cancel = CancellationToken::new();
        let dial = Dial {
            platform: &platform,
            remote: endpoint.local_addr().unwrap(),
            detour_domain: None,
            source: None,
            deadline: Instant::now() + DRAIN,
            cancel: &cancel,
            scope: None,
        };
        let mut attempt = Box::pin(client.dial(&registry, &dial));
        let peer = tokio::select! {
            _ = &mut attempt => panic!("parent published before peer SETTINGS"),
            peer = async {
                let peer = accept(&endpoint).await;
                let mut control = peer.accept_uni().await.unwrap();
                let mut first = [0u8; 1];
                control.read_exact(&mut first).await.unwrap();
                (peer, control)
            } => peer,
        };
        assert_eq!(registry.memory_budget.used_bytes(), 8);
        assert_eq!(registry.capacity.available_permits(), 1);
        assert!(registry.memory_budget.try_reserve(1).is_none());
        cancel.cancel();
        assert_eq!(attempt.await.err().unwrap().kind, Kind::Cancelled);
        registry.shutdown(DRAIN).await;
        assert_eq!(registry.memory_budget.used_bytes(), 0);
        assert_eq!(registry.snapshot().connections_established, 0);
        assert!(registry.snapshot().clean());
        drop(peer);
        tasks
            .close_endpoint(
                endpoint,
                0,
                Instant::now() + DRAIN,
                true,
                std::future::pending(),
            )
            .await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn reconnect_after_close_respects_two_transport_slots() {
    exercise_reconnect(2, 2).await;
}

#[tokio::test]
async fn turnover_replaces_a_closed_parent_with_only_one_window() {
    exercise_reconnect(2, 1).await;
}

#[tokio::test]
async fn turnover_observes_close_before_the_last_live_slot_is_returned() {
    exercise_reconnect(1, 1).await;
}

async fn exercise_reconnect(slots: usize, windows: u64) {
    tokio::time::timeout(ROUND_TRIP, async {
        let (mut client, endpoint, tasks) = pair();
        client.memory_cost = 8 * 1024 * 1024;
        if windows == 1 {
            client.max_streams_per_connection = 1;
        }
        let budget = windows * client.memory_cost;
        let registry = ClientRegistry::new(slots, 1).with_memory_budget(budget);
        let platform = PlatformNetwork::default();
        let cancel = CancellationToken::new();
        let remote = endpoint.local_addr().unwrap();
        let mut times = Vec::new();
        for sequence in 0..12u8 {
            let dial = Dial {
                platform: &platform,
                remote,
                detour_domain: None,
                source: None,
                deadline: Instant::now() + DRAIN,
                cancel: &cancel,
                scope: None,
            };
            let started = Instant::now();
            let (ready, upstream) = tokio::try_join!(client.dial(&registry, &dial), async {
                Ok(accept(&endpoint).await)
            })
            .unwrap();
            let mut stream = ready.stream;
            let mut peer = accept_stream(&mut stream, &upstream).await;
            if windows == 1 && slots == 2 && sequence == 0 {
                let denied = client.dial(&registry, &dial).await.err().unwrap();
                assert_eq!(denied.kind, Kind::Platform(PlatformNetworkError::QuicMemoryLimit));
                assert_eq!(registry.memory_budget.snapshot().rejected_total, 1);
                assert_eq!(registry.snapshot().retirement_waits, 0);
                assert!(upstream.close_reason().is_none());
            }
            exchange(&mut stream, &mut peer).await;
            if sequence != 0 {
                times.push(started.elapsed().as_micros());
            }
            let block = vec![sequence; 65536];
            let mut received = vec![0; block.len()];
            let (write, read) =
                tokio::join!(stream.write_all(&block), peer.read_exact(&mut received));
            write.unwrap();
            read.unwrap();
            assert_eq!(received, block);
            let snapshot = registry.snapshot();
            assert!(snapshot.connections <= slots);
            assert!(registry.memory_budget.used_bytes() <= budget);
            assert_eq!(snapshot.connections_established, usize::from(sequence) + 1);
            assert_ne!(snapshot.last_local_port, 0);
            let Stream {
                _reservation: active,
                ..
            } = &stream;
            let conn = active.as_ref().unwrap().connection();
            if windows == 1 && sequence % 2 == 1 {
                upstream.close(0u32.into(), b"");
                conn.closed().await;
            } else {
                conn.close(0u32.into(), b"");
            }
            drop((stream, peer, upstream));
            // Also exercise the interval before the supervisor observes close.
            while (windows == 2 || sequence % 3 == 0)
                && registry.snapshot().active_connections() != 0
            {
                tokio::task::yield_now().await;
            }
        }
        registry.shutdown(DRAIN).await;
        let terminal = registry.snapshot();
        assert!(terminal.clean(), "{terminal:?}");
        // The deliberate attempt against a live parent above is the sole rejection.
        assert_eq!(registry.memory_budget.snapshot().rejected_total, u64::from(windows == 1 && slots == 2));
        assert!(registry.memory_budget.snapshot().peak_used_bytes <= budget);
        assert_eq!(registry.memory_budget.used_bytes(), 0);
        assert_eq!(registry.capacity.available_permits(), slots);
        assert_eq!(registry.live_capacity.available_permits(), slots);
        assert_eq!(terminal.sockets_opened, 12, "{terminal:?}");
        assert_eq!(terminal.sockets_closed, 12, "{terminal:?}");
        tasks
            .close_endpoint(
                endpoint,
                0,
                Instant::now() + DRAIN,
                true,
                std::future::pending(),
            )
            .await;
        let server_terminal = tasks.counters().snapshot();
        assert!(server_terminal.clean(), "{server_terminal:?}");
        assert_eq!(server_terminal.sockets_opened, 1, "{server_terminal:?}");
        assert_eq!(server_terminal.sockets_closed, 1, "{server_terminal:?}");
        eprintln!("Reconnect through first echo in microseconds {times:?}");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn auxiliary_cleanup_covers_rejected_publication_and_active_stop() {
    use weneed_quic_transport::runtime::{SessionIo, SessionPool};
    let (client, endpoint, tasks) = pair();
    let remote = endpoint.local_addr().unwrap();
    for reject in [true, false] {
        let pool = SessionPool::new();
        let authority = NetworkAuthority::default();
        let lease = authority
            .commit_candidate(authority.begin_candidate().unwrap())
            .unwrap();
        let config = client.config.clone();
        let cancel = CancellationToken::new();
        let interrupt = cancel.clone();
        let marker = Arc::new(());
        let observed = Arc::downgrade(&marker);
        let (tx, rx) = oneshot::channel();
        let connect = pool.acquire::<_, VlessRawFailure>(
            Instant::now() + DRAIN,
            &cancel,
            |_| None,
            move |drivers, resources| async move {
                let socket = UdpSocket::bind((HOST, 0)).unwrap();
                tx.send(socket.local_addr().unwrap()).unwrap();
                let endpoint =
                    quinn::Endpoint::new(quinn::EndpointConfig::default(), None, socket, drivers)
                        .unwrap();
                let conn = endpoint
                    .connect_with(config, remote, NAME)
                    .unwrap()
                    .await
                    .unwrap();
                resources.auxiliary().spawn(async move {
                    std::future::pending::<()>().await;
                    drop(marker);
                });
                if reject {
                    // Cancel in the final poll after handshake but before admission.
                    interrupt.cancel();
                }
                Ok((
                    Arc::new(()),
                    SessionIo {
                        endpoint,
                        conn,
                        code: 0,
                        released: CancellationToken::new(),
                        lease,
                        resources,
                        drivers: None,
                    },
                ))
            },
        );
        let (result, peer) = tokio::time::timeout(ROUND_TRIP, async {
            tokio::join!(connect, accept(&endpoint))
        })
        .await
        .unwrap();
        if reject {
            assert_eq!(result.unwrap_err().kind, Kind::Cancelled);
            assert!(observed.upgrade().is_none());
        } else {
            result.unwrap();
            assert!(observed.upgrade().is_some());
        }
        pool.shutdown(Instant::now() + DRAIN).await;
        let done = pool.snapshot();
        assert!(done.clean(), "{done:?}");
        assert_eq!(done.connections_established, usize::from(!reject));
        assert!(observed.upgrade().is_none());
        assert_eq!(authority.snapshot().active_leases, 0);
        assert_ne!(rx.await.expect("socket local addr").port(), 0);
        assert_eq!(done.sockets_opened, 1, "{done:?}");
        assert_eq!(done.sockets_closed, 1, "{done:?}");
        drop(peer);
    }
    tasks
        .close_endpoint(
            endpoint,
            0,
            Instant::now() + DRAIN,
            true,
            std::future::pending(),
        )
        .await;
}

#[tokio::test]
async fn retirement_wait_allows_reuse_and_stops_without_a_transport_slot() {
    tokio::time::timeout(ROUND_TRIP, async {
        let (client, endpoint, tasks) = pair();
        let registry = ClientRegistry::new(2, 1);
        let platform = PlatformNetwork::default();
        let cancel = CancellationToken::new();
        let dial = |remote| Dial {
            platform: &platform,
            remote,
            detour_domain: None,
            source: None,
            deadline: Instant::now() + ROUND_TRIP,
            cancel: &cancel,
            scope: None,
        };
        let first = dial(endpoint.local_addr().unwrap());
        let (reservation, peer) = tokio::join!(
            client.with_parent(&registry, &first, async |slot| Ok(slot)),
            accept(&endpoint)
        );
        let existing = reservation.unwrap();
        // Model a second transport in retirement. It cannot complete until
        // the test explicitly returns the physical permit.
        let ParentCapacity { live, transport } = registry.reserve_capacity().await.unwrap();
        drop(live);
        let other = UdpSocket::bind((HOST, 0)).unwrap();
        let next = dial(other.local_addr().unwrap());
        let mut waiting = Box::pin(client.with_parent(&registry, &next, async |slot| Ok(slot)));
        tokio::select! {
            biased;
            _ = &mut waiting => panic!("retiring transport was still occupied"),
            () = async {
                while registry.snapshot().retirement_waits == 0 {
                    tokio::task::yield_now().await;
                }
            } => {}
        }
        let reused = tokio::time::timeout(
            BOUND,
            client.with_parent(&registry, &first, async |slot| Ok(slot)),
        )
        .await
        .expect("retirement wait blocked reuse of a live parent")
        .unwrap();
        assert!(Arc::ptr_eq(&existing.parent, &reused.parent));
        drop((existing, reused));
        let (result, ()) = tokio::join!(waiting, registry.shutdown(DRAIN));
        assert_eq!(result.err().unwrap().kind, Kind::Cancelled);
        drop(transport);
        assert_eq!(registry.capacity.available_permits(), 2);
        assert_eq!(registry.live_capacity.available_permits(), 2);
        assert_eq!(registry.snapshot().connections_established, 1);
        assert!(registry.snapshot().clean());
        drop(peer);
        tasks
            .close_endpoint(
                endpoint,
                0,
                Instant::now() + DRAIN,
                true,
                std::future::pending(),
            )
            .await;
    })
    .await
    .unwrap();
}

#[cfg(feature = "transport-xhttp-h3")]
#[tokio::test]
async fn quic_memory_race_during_xmux_expansion_reuses_a_live_parent() {
    let plan = weneed_config_adapter::parse_native_config_json(&serde_json::json!({
        "general": {"schema": {"major":1,"minor":0}},
        "inbound": [{"tag":"local","protocol":"socks","listen":{"address":"127.0.0.1","port":1080}}],
        "outbound": [{"tag":"web","protocol":"vless","server":{"address":"127.0.0.1","port":443},
            "settings":{"uuid":"00112233-4455-6677-8899-aabbccddeeff"},
            "security":{"type":"tls","settings":{"serverName":"localhost"}},
            "transport":{"type":"xhttp","settings":{"httpVersion":"h3","mode":"packet-up",
                "xmux":{"maxConnections":2,"scaleUpStreams":1,"maxRequests":200}}}}],
        "route":{"final":"web"}
    }).to_string()).unwrap();
    let Some(weneed_config_adapter::NativeXhttpPlan::Outbound { xmux, .. }) =
        plan.outbounds()[0].stream().unwrap().xhttp().unwrap().native()
    else { panic!("expected an H3 pool") };
    tokio::time::timeout(ROUND_TRIP, async {
        let (client, endpoint, tasks) = pair();
        let mut client = client.with_h3_xmux(xmux, 1);
        client.memory_cost = 8;
        let registry = ClientRegistry::new(2, 1).with_memory_budget(16);
        let platform = PlatformNetwork::default();
        let cancel = CancellationToken::new();
        let dial = Dial {
            platform: &platform,
            remote: endpoint.local_addr().unwrap(),
            detour_domain: None,
            source: None,
            deadline: Instant::now() + DRAIN,
            cancel: &cancel,
            scope: None,
        };
        let reserve = || client.with_parent(&registry, &dial, async |slot| Ok(slot));
        let (first, peer) = tokio::join!(reserve(), accept(&endpoint));
        let first = first.unwrap();
        // Hold the second dial between its optimistic room check and the actual reservation.
        let (owner, receiver) = watch::channel(None);
        registry.bind_owner(receiver);
        let mut pending = Box::pin(reserve());
        std::future::poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        }).await;
        assert_eq!(registry.capacity.available_permits(), 0);
        let competitor = registry.memory_budget.try_reserve(8).unwrap();
        owner.send(Some(tokio::runtime::Handle::current())).unwrap();
        let second = pending.await.unwrap();
        assert!(Arc::ptr_eq(&first.parent, &second.parent));
        assert_eq!(registry.memory_budget.snapshot().rejected_total, 0);
        assert_eq!(registry.memory_budget.snapshot().budget_waits_total, 0);
        drop((first, second, competitor));
        registry.shutdown(DRAIN).await;
        assert_eq!(registry.memory_budget.used_bytes(), 0);
        drop(peer);
        tasks.close_endpoint(endpoint, 0, Instant::now() + DRAIN, true, std::future::pending()).await;
    }).await.unwrap();
}

#[tokio::test]
async fn retirement_wait_rechecks_a_parent_that_regained_stream_capacity() {
    tokio::time::timeout(ROUND_TRIP, async {
        let (mut client, endpoint, tasks) = pair();
        client.max_streams_per_connection = 1;
        let registry = ClientRegistry::new(2, 1);
        let platform = PlatformNetwork::default();
        let cancel = CancellationToken::new();
        let dial = Dial {
            platform: &platform,
            remote: endpoint.local_addr().unwrap(),
            detour_domain: None,
            source: None,
            deadline: Instant::now() + ROUND_TRIP,
            cancel: &cancel,
            scope: None,
        };
        let reserve = || client.with_parent(&registry, &dial, async |slot| Ok(slot));
        let (slot, peer) = tokio::join!(reserve(), accept(&endpoint));
        let slot = slot.unwrap();
        let parent = Arc::downgrade(&slot.parent);
        let ParentCapacity { live, transport } = registry.reserve_capacity().await.unwrap();
        drop(live);
        let mut waiting = Box::pin(reserve());
        tokio::select! {
            biased;
            _ = &mut waiting => panic!("no free stream or transport yet"),
            () = async {
                while registry.snapshot().retirement_waits == 0 {
                    tokio::task::yield_now().await;
                }
            } => {}
        }
        drop(slot);
        drop(transport);
        let reused = waiting.await.unwrap();
        assert!(Weak::ptr_eq(&parent, &Arc::downgrade(&reused.parent)));
        assert_eq!(registry.capacity.available_permits(), 1);
        assert_eq!(registry.live_capacity.available_permits(), 1);
        drop(reused);
        registry.shutdown(DRAIN).await;
        assert_eq!(registry.snapshot().connections_established, 1);
        assert!(registry.snapshot().clean());
        drop(peer);
        tasks
            .close_endpoint(
                endpoint,
                0,
                Instant::now() + DRAIN,
                true,
                std::future::pending(),
            )
            .await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn retirement_admission_waits_only_for_owned_transports() {
    let registry = ClientRegistry::new(1, 1);
    let platform = PlatformNetwork::default();
    let cancel = CancellationToken::new();
    let mut dial = Dial {
        platform: &platform,
        remote: SocketAddr::from((HOST, 443)),
        detour_domain: None,
        source: None,
        deadline: Instant::now() + DRAIN,
        cancel: &cancel,
        scope: None,
    };
    let ParentCapacity { live, transport } = registry.reserve_capacity().await.unwrap();
    let full = || async {
        let error = registry.reserve_capacity().await.err().unwrap();
        assert!(matches!(error.kind, Kind::Io(io::ErrorKind::WouldBlock)));
    };
    full().await;
    assert_eq!(registry.snapshot().retirement_waits, 0);
    drop(live);
    let mut waiting = Box::pin(during_establishment(
        &registry,
        &dial,
        registry.reserve_capacity(),
    ));
    std::future::poll_fn(|cx| {
        assert!(waiting.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    // One waiting successor occupies the only live slot. A further dial
    // must not create an unbounded queue behind the same retiring parent.
    full().await;
    cancel.cancel();
    assert_eq!(waiting.await.err().unwrap().kind, Kind::Cancelled);
    assert_eq!(registry.live_capacity.available_permits(), 1);
    assert_eq!(registry.capacity.available_permits(), 0);
    assert_eq!(registry.snapshot().retirement_waits, 1);
    assert_eq!(registry.memory_budget.snapshot().budget_waits_total, 0);
    assert_eq!(registry.memory_budget.snapshot().rejected_total, 0);

    let fresh = CancellationToken::new();
    dial.cancel = &fresh;
    dial.deadline = Instant::now();
    let error = during_establishment(&registry, &dial, registry.reserve_capacity())
        .await
        .err()
        .unwrap();
    assert_eq!(error.kind, Kind::Deadline);
    dial.deadline = Instant::now() + DRAIN;
    let mut next = Box::pin(during_establishment(
        &registry,
        &dial,
        registry.reserve_capacity(),
    ));
    std::future::poll_fn(|cx| {
        assert!(next.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    drop(transport);
    let successor = next.await.unwrap();
    full().await;
    drop(successor);
    assert_eq!(registry.capacity.available_permits(), 1);
    assert_eq!(registry.live_capacity.available_permits(), 1);
    assert!(registry.snapshot().clean());
}

#[cfg(all(feature = "transport-xhttp-h3", feature = "experimental-h3"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lifecycle_idle_retirement_respects_quinn_close_then_redial_is_clean() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let (client, endpoint, tasks) = pair();
        let (remote, _relay) = super::quic_window_autotune_tests::delayed_loopback(
            endpoint.local_addr().unwrap(),
            Duration::from_millis(240),
        )
        .await;
        let platform = PlatformNetwork::default();
        let registry = ClientRegistry::new(2, 1);
        let cancel = CancellationToken::new();
        let mut dial = Dial {
            platform: &platform,
            remote,
            detour_domain: None,
            source: None,
            deadline: Instant::now() + DRAIN,
            cancel: &cancel,
            scope: None,
        };
        for attempt in 1..=2 {
            dial.deadline = Instant::now() + DRAIN;
            let (ready, upstream) = tokio::join!(client.dial(&registry, &dial), accept(&endpoint));
            let mut ready = ready.unwrap();
            let mut peer = accept_stream(&mut ready.stream, &upstream).await;
            exchange(&mut ready.stream, &mut peer).await;
            drop((ready, peer));
            if attempt == 1 {
                while registry.snapshot().connections != 0 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                assert_eq!(registry.snapshot().drain_timeouts, 0);
            } else {
                registry.shutdown(DRAIN).await;
            }
            assert_eq!(registry.snapshot().connections_established, attempt);
        }
        let terminal = registry.snapshot();
        assert!(terminal.clean(), "{terminal:?}");
        assert_eq!(terminal.forced_drains, 0);
        assert_ne!(terminal.last_local_port, 0);
        assert_eq!(terminal.sockets_opened, 2, "{terminal:?}");
        assert_eq!(terminal.sockets_closed, 2, "{terminal:?}");
        tasks
            .close_endpoint(
                endpoint,
                0,
                Instant::now() + DRAIN,
                true,
                std::future::pending(),
            )
            .await;
        let server_terminal = tasks.counters().snapshot();
        assert!(server_terminal.clean(), "{server_terminal:?}");
        assert_eq!(server_terminal.sockets_opened, 1, "{server_terminal:?}");
        assert_eq!(server_terminal.sockets_closed, 1, "{server_terminal:?}");
    })
    .await
    .unwrap();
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
        while {
            let snap = registry.snapshot();
            snap.connections != 1 || snap.sockets_closed != 1
        } {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let after_revoke = registry.snapshot();
        assert_eq!(after_revoke.sockets_opened, 2, "{after_revoke:?}");
        assert_eq!(after_revoke.sockets_closed, 1, "{after_revoke:?}");
        exchange(&mut second.stream, &mut new_peer).await;

        authority.stop();
        drop(second);
        registry.shutdown(DRAIN).await;
        let terminal = registry.snapshot();
        assert!(terminal.clean(), "{terminal:?}");
        assert_eq!(terminal.workers_joined, 2);
        assert_eq!(terminal.sockets_opened, 2, "{terminal:?}");
        assert_eq!(terminal.sockets_closed, 2, "{terminal:?}");
        assert_eq!(authority.snapshot().active_leases, 0);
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
        let server_terminal = server_tasks.counters().snapshot();
        assert!(server_terminal.clean(), "{server_terminal:?}");
        assert_eq!(server_terminal.sockets_opened, 1, "{server_terminal:?}");
        assert_eq!(server_terminal.sockets_closed, 1, "{server_terminal:?}");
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
    // Both client generations and the blocked prepare stay live across shutdown.
    let scenario = async {
        let (client, endpoint, server_tasks) = pair();
        let next = Client {
            config: client.config.clone(),
            name: client.name.clone(),
            #[cfg(feature = "transport-quic")]
            protection: client.protection.clone(),
            parents: Mutex::new(Vec::new()),
            dns_pool: DnsPoolState::default(),
            windows: Arc::default(),
            protocol: Protocol::Vless { automatic_keep_alive: true },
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
            thread = entered => assert_eq!(thread.expect("protect callback entered"), "weneed-quic-udp-prepare"),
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
        assert_eq!(terminal.sockets_opened, 1, "{terminal:?}");
        assert_eq!(terminal.sockets_closed, 1, "{terminal:?}");
        assert_eq!(platform.network_authority().snapshot().active_leases, 0);
        assert_eq!(pending.await.err().expect("late dial cancelled").kind, Kind::Cancelled);
        println!("QUIC preparation exceeded the stop budget, joined after release, late bind fenced and prior UDP socket closed");
        drop(peer);
        drop(upstream);
        server_tasks.close_endpoint(endpoint, 0, Instant::now() + BOUND, true, std::future::pending()).await;
    };
    tokio::time::timeout(BOUND, Box::pin(scenario))
        .await
        .expect("late preparation and shutdown must converge");
}

#[tokio::test]
async fn g09_quic_client_evicts_and_retires_stale_parent_on_tls_auth_gen_and_expiry() {
    use std::sync::atomic::{AtomicU64, Ordering};

    tokio::time::timeout(ROUND_TRIP, async {
        let (client, endpoint, server_tasks) = pair();
        let tls_auth_gen = Arc::new(AtomicU64::new(1));
        let client_cert_gen = Arc::new(AtomicU64::new(1));
        let ntp = Arc::new(weneed_platform_net::NtpClock::new(true));
        let client = client.with_tls_meta(Some(weneed_tls_certs::raw_tls_config::ClientTlsSessionTemplate {
            tls_auth_gen: Some(Arc::clone(&tls_auth_gen)),
            client_cert_gen: Some(Arc::clone(&client_cert_gen)),
            client_cert_resolver: None,
            static_client_leaf_der: None,
            ntp_clock: Some(Arc::clone(&ntp)),
            ..Default::default()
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

#[tokio::test]
async fn happy_eyeballs_advances_immediately_on_local_unreachable() {
    tokio::time::timeout(ROUND_TRIP, async {
        let (client, endpoint, server_tasks) = pair();
        let cost = 1_048_576_u64;
        let client = client.with_memory_cost(cost);
        let budget = weneed_quic_transport::QuicMemoryBudget::new(cost * 2);
        let registry = ClientRegistry::new(4, 4).with_shared_memory_budget(Arc::clone(&budget));
        let platform = PlatformNetwork::default();
        let cancel = CancellationToken::new();
        let live_addr = endpoint.local_addr().expect("live server local addr");
        let bad_v6 = SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), live_addr.port());
        let candidates = vec![
            // IPv6 remote paired with IPv4 bind source triggers immediate SourceFamilyMismatch
            // (local unreachable) across every OS without relying on host routing tables.
            DialCandidate {
                remote: bad_v6,
                source: Some(std::net::IpAddr::V4(HOST)),
            },
            DialCandidate {
                remote: live_addr,
                source: None,
            },
        ];
        let dial = Dial {
            platform: &platform,
            remote: bad_v6,
            detour_domain: None,
            source: Some(std::net::IpAddr::V4(HOST)),
            deadline: Instant::now() + BOUND,
            cancel: &cancel,
            scope: None,
        };

        let (established, srv) = tokio::join!(
            client.dial_candidates(&registry, &dial, &candidates),
            accept(&endpoint)
        );
        let mut established = established.expect("second candidate must win immediately");
        let mut peer = accept_stream(&mut established.stream, &srv).await;
        exchange(&mut established.stream, &mut peer).await;

        assert_eq!(budget.used_bytes(), cost);
        assert_eq!(registry.snapshot().connections_established, 1);

        drop((established, peer, srv));
        registry.shutdown(DRAIN).await;
        assert_eq!(budget.used_bytes(), 0);
        let snap = registry.snapshot();
        assert!(snap.clean(), "{snap:?}");
        server_tasks
            .close_endpoint(endpoint, 0, Instant::now() + BOUND, true, std::future::pending())
            .await;
    })
    .await
    .expect("local unreachable immediate advance test timed out");
}

#[tokio::test]
async fn happy_eyeballs_staggers_cancels_blackhole_reuses_winner_with_zero_memory_leak() {
    tokio::time::timeout(ROUND_TRIP, async {
        let (client, endpoint, server_tasks) = pair();
        let cost = 1_048_576_u64;
        let client = client.with_memory_cost(cost);
        let budget = weneed_quic_transport::QuicMemoryBudget::new(cost * 2);
        let registry = ClientRegistry::new(4, 4).with_shared_memory_budget(Arc::clone(&budget));
        let platform = PlatformNetwork::default();
        let cancel = CancellationToken::new();

        let blackhole = tokio::net::UdpSocket::bind((HOST, 0))
            .await
            .expect("bind silent blackhole udp socket");
        let blackhole_addr = blackhole.local_addr().expect("blackhole local addr");
        let live_addr = endpoint.local_addr().expect("live server local addr");

        let candidates = vec![
            DialCandidate {
                remote: blackhole_addr,
                source: None,
            },
            DialCandidate {
                remote: live_addr,
                source: None,
            },
        ];
        let dial = Dial {
            platform: &platform,
            remote: blackhole_addr,
            detour_domain: None,
            source: None,
            deadline: Instant::now() + BOUND,
            cancel: &cancel,
            scope: None,
        };

        let probe_blackhole = async {
            let mut buf = [0u8; 2048];
            let (n, _src) = blackhole
                .recv_from(&mut buf)
                .await
                .expect("blackhole must observe primary QUIC Initial datagram");
            assert!(n > 0);
        };

        let (established, srv, ()) = tokio::join!(
            client.dial_candidates(&registry, &dial, &candidates),
            accept(&endpoint),
            probe_blackhole,
        );
        let mut established = established.expect("staggered second candidate must win");
        let mut peer = accept_stream(&mut established.stream, &srv).await;
        exchange(&mut established.stream, &mut peer).await;

        // Losing blackhole attempt must already have released its memory guard,
        // socket, and connection slot before dial_candidates returned.
        assert_eq!(
            budget.used_bytes(),
            cost,
            "loser QuicMemoryBudget must be released deterministically before winner returns"
        );
        let active_snap = registry.snapshot();
        assert_eq!(active_snap.connections, 1, "{active_snap:?}");
        assert_eq!(active_snap.connections_established, 1, "{active_snap:?}");
        assert_eq!(active_snap.sockets_opened, 2, "{active_snap:?}");
        assert_eq!(active_snap.sockets_closed, 1, "{active_snap:?}");

        // Second dial with the same candidate list must reuse the pooled winning parent
        // instead of re-racing the blackholed primary candidate.
        let mut second = client
            .dial_candidates(&registry, &dial, &candidates)
            .await
            .expect("second dial must reuse pooled winning parent");
        let mut peer2 = accept_stream(&mut second.stream, &srv).await;
        exchange(&mut second.stream, &mut peer2).await;
        let reused_snap = registry.snapshot();
        assert_eq!(reused_snap.connections_established, 1, "{reused_snap:?}");
        assert_eq!(reused_snap.sockets_opened, 2, "{reused_snap:?}");

        drop((established, second, peer, peer2, srv));
        registry.shutdown(DRAIN).await;
        assert_eq!(budget.used_bytes(), 0);
        assert_eq!(platform.network_authority().snapshot().active_leases, 0);
        let final_snap = registry.snapshot();
        assert!(final_snap.clean(), "{final_snap:?}");
        assert_eq!(final_snap.sockets_opened, 2, "{final_snap:?}");
        assert_eq!(final_snap.sockets_closed, 2, "{final_snap:?}");
        server_tasks
            .close_endpoint(endpoint, 0, Instant::now() + BOUND, true, std::future::pending())
            .await;
    })
    .await
    .expect("staggered blackhole failover test timed out");
}

struct SharedCertPairFixture {
    client: Client,
    server_a: (quinn::Endpoint, Arc<Tasks>),
    server_b: (quinn::Endpoint, Arc<Tasks>),
}

fn build_shared_cert_client_and_two_servers(cost: u64) -> SharedCertPairFixture {
    let generated = rcgen::generate_simple_self_signed(vec![NAME.to_owned()])
        .expect("generate self-signed cert");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(generated.cert.der().clone())
        .expect("add root cert");
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls 1.3 client")
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls).expect("quinn client crypto"),
    ));
    client_cfg.transport_config(Arc::new(transport_config(false)));

    let make_server = || {
        let mut srv_tls = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls 1.3 server")
            .with_no_client_auth()
            .with_single_cert(
                vec![generated.cert.der().clone()],
                PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()).into(),
            )
            .expect("server cert");
        srv_tls.alpn_protocols = vec![b"h2".to_vec()];
        let mut srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(srv_tls).expect("quinn server crypto"),
        ));
        srv_cfg.transport_config(Arc::new(transport_config(true)));
        let tasks = Arc::new(Tasks::new(Arc::new(Counters::default())));
        let std_sock = UdpSocket::bind((HOST, 0)).expect("bind test server udp");
        let ep = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(srv_cfg),
            std_sock,
            tasks.clone(),
        )
        .expect("server endpoint");
        (ep, tasks)
    };

    let client = Client {
        config: client_cfg,
        name: NAME.to_owned(),
        #[cfg(feature = "transport-quic")]
        protection: PacketProtection::unwrapped(),
        parents: Mutex::new(Vec::new()),
        dns_pool: DnsPoolState::default(),
        windows: Arc::default(),
        protocol: Protocol::Vless { automatic_keep_alive: true },
        #[cfg(feature = "transport-xhttp-h3")]
        native_xmux: None,
        #[cfg(feature = "transport-xhttp-h3")]
        hopping: None,
        quic_general: weneed_config_adapter::NativeQuicGeneralPlan::default(),
        max_streams_per_connection: 0,
        memory_cost: cost,
        ech: None,
        tls_meta: None,
    };
    SharedCertPairFixture {
        client,
        server_a: make_server(),
        server_b: make_server(),
    }
}

async fn spawn_delayed_udp_forwarder(
    target: SocketAddr,
    delay: Duration,
    stop: CancellationToken,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let front = Arc::new(
        tokio::net::UdpSocket::bind((HOST, 0))
            .await
            .expect("bind delayed front udp"),
    );
    let front_addr = front.local_addr().expect("delayed front addr");
    let back = Arc::new(
        tokio::net::UdpSocket::bind((HOST, 0))
            .await
            .expect("bind delayed back udp"),
    );
    back.connect(target).await.expect("connect back sock");
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        let (first_len, client_peer) = tokio::select! {
            () = stop.cancelled() => return,
            res = front.recv_from(&mut buf) => match res {
                Ok(pair) => pair,
                Err(_) => return,
            },
        };
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(delay) => {}
        }
        if back.send(&buf[..first_len]).await.is_err() {
            return;
        }
        let mut c2s = [0u8; 4096];
        let mut s2c = [0u8; 4096];
        loop {
            tokio::select! {
                () = stop.cancelled() => break,
                res = front.recv_from(&mut c2s) => {
                    let Ok((n, _)) = res else { break };
                    if back.send(&c2s[..n]).await.is_err() { break; }
                }
                res = back.recv(&mut s2c) => {
                    let Ok(n) = res else { break };
                    if front.send_to(&s2c[..n], client_peer).await.is_err() { break; }
                }
            }
        }
    });
    (front_addr, task)
}

#[tokio::test]
async fn happy_eyeballs_memory_limit_on_staggered_probe_degrades_to_serial_and_lets_first_succeed()
{
    tokio::time::timeout(ROUND_TRIP, async {
        let cost = 1_048_576_u64;
        let SharedCertPairFixture {
            client,
            server_a: (ep0, tasks0),
            server_b: (ep1, tasks1),
        } = build_shared_cert_client_and_two_servers(cost);
        let addr0 = ep0.local_addr().expect("ep0 local addr");
        let addr1 = ep1.local_addr().expect("ep1 local addr");
        let proxy_stop = CancellationToken::new();
        let (delayed_addr, proxy_task) =
            spawn_delayed_udp_forwarder(addr0, Duration::from_millis(500), proxy_stop.clone())
                .await;

        let budget = weneed_quic_transport::QuicMemoryBudget::new(cost);
        let registry = ClientRegistry::new(4, 4).with_shared_memory_budget(Arc::clone(&budget));
        let platform = PlatformNetwork::default();
        let cancel = CancellationToken::new();
        let candidates = vec![
            DialCandidate {
                remote: delayed_addr,
                source: None,
            },
            DialCandidate {
                remote: addr1,
                source: None,
            },
        ];
        let dial = Dial {
            platform: &platform,
            remote: delayed_addr,
            detour_domain: None,
            source: None,
            deadline: Instant::now() + BOUND,
            cancel: &cancel,
            scope: None,
        };

        let ep1_accepted = Arc::new(AtomicUsize::new(0));
        let ep1_accepted_c = Arc::clone(&ep1_accepted);
        let ep1_watcher = tokio::spawn(async move {
            if ep1.accept().await.is_some() {
                ep1_accepted_c.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            }
            ep1
        });

        let (established, srv0) = tokio::join!(
            client.dial_candidates(&registry, &dial, &candidates),
            accept(&ep0),
        );
        let mut established =
            established.expect("candidate 0 must survive memory-limit serial degradation");
        let mut peer0 = accept_stream(&mut established.stream, &srv0).await;
        // Run loopback ping-pong exchanges on the now-unthrottled forwarder so RFC 9002 EWMA
        // decays the artificially delayed Initial RTT (~500ms) back to normal loopback RTT
        // before graceful QUIC drain.
        for _ in 0..24 {
            exchange(&mut established.stream, &mut peer0).await;
        }

        assert_eq!(
            ep1_accepted.load(std::sync::atomic::Ordering::Acquire),
            0,
            "staggered candidate 1 should have hit QuicMemoryLimit and degraded to serial"
        );
        assert_eq!(
            budget.snapshot().rejected_total,
            0,
            "degraded staggered probe must not record a terminal QuicMemoryBudget rejection"
        );
        assert_eq!(budget.used_bytes(), cost);

        drop((established, peer0, srv0));
        registry.shutdown(DRAIN).await;
        assert_eq!(budget.used_bytes(), 0);
        let snap = registry.snapshot();
        assert!(snap.clean(), "{snap:?}");

        tasks0
            .close_endpoint(ep0, 0, Instant::now() + BOUND, true, std::future::pending())
            .await;
        proxy_stop.cancel();
        let _ = proxy_task.await;
        ep1_watcher.abort();
        let _ = ep1_watcher.await;
        tasks1.drain(Instant::now() + BOUND, true).await;
    })
    .await
    .expect("memory-limit serial degradation test timed out");
}

#[tokio::test]
async fn happy_eyeballs_memory_limit_serial_fallback_retries_second_after_first_fails() {
    tokio::time::timeout(ROUND_TRIP, async {
        let (client, endpoint, server_tasks) = pair();
        let cost = 1_048_576_u64;
        let client = client.with_memory_cost(cost);
        // Budget allows only 1 connection at a time.
        let budget = weneed_quic_transport::QuicMemoryBudget::new(cost);
        let registry = ClientRegistry::new(4, 4).with_shared_memory_budget(Arc::clone(&budget));
        // Per-attempt handshake timeout of 1500ms lets candidate 1 probe at 300ms (hitting
        // QuicMemoryLimit and degrading to serial), then candidate 0 times out at 1500ms,
        // deterministically releases its memory guard, and candidate 1 succeeds serially
        // with generous margin for slow CI runners.
        let platform = PlatformNetwork::default()
            .with_phase_timeouts(None, Some(Duration::from_millis(1500)));
        let cancel = CancellationToken::new();

        let blackhole = tokio::net::UdpSocket::bind((HOST, 0))
            .await
            .expect("bind blackhole udp socket");
        let blackhole_addr = blackhole.local_addr().expect("blackhole local addr");
        let live_addr = endpoint.local_addr().expect("live server local addr");
        let candidates = vec![
            DialCandidate {
                remote: blackhole_addr,
                source: None,
            },
            DialCandidate {
                remote: live_addr,
                source: None,
            },
        ];
        let dial = Dial {
            platform: &platform,
            remote: blackhole_addr,
            detour_domain: None,
            source: None,
            deadline: Instant::now() + BOUND,
            cancel: &cancel,
            scope: None,
        };

        let (established, srv) = tokio::join!(
            client.dial_candidates(&registry, &dial, &candidates),
            accept(&endpoint),
        );
        let mut established =
            established.expect("candidate 1 must succeed serially after candidate 0 releases budget");
        let mut peer = accept_stream(&mut established.stream, &srv).await;
        exchange(&mut established.stream, &mut peer).await;

        assert_eq!(budget.used_bytes(), cost);
        assert_eq!(budget.snapshot().rejected_total, 0);
        assert_eq!(registry.snapshot().connections_established, 1);

        drop((established, peer, srv));
        registry.shutdown(DRAIN).await;
        assert_eq!(budget.used_bytes(), 0);
        let snap = registry.snapshot();
        assert!(snap.clean(), "{snap:?}");
        server_tasks
            .close_endpoint(endpoint, 0, Instant::now() + BOUND, true, std::future::pending())
            .await;
    })
    .await
    .expect("memory-limit serial fallback test timed out");
}

fn build_doq_client_and_server(cost: u64) -> (Client, quinn::Endpoint, Arc<Tasks>) {
    let generated = rcgen::generate_simple_self_signed(vec![NAME.to_owned()])
        .expect("generate doq self-signed cert");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(generated.cert.der().clone())
        .expect("add root cert");
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls 1.3 client")
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"doq".to_vec()];
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls).expect("quinn doq client crypto"),
    ));
    client_cfg.transport_config(Arc::new(transport_config(false)));

    let mut srv_tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls 1.3 server")
        .with_no_client_auth()
        .with_single_cert(
            vec![generated.cert.der().clone()],
            PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()).into(),
        )
        .expect("server cert");
    srv_tls.alpn_protocols = vec![b"doq".to_vec()];
    let mut srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(srv_tls).expect("quinn doq server crypto"),
    ));
    srv_cfg.transport_config(Arc::new(transport_config(true)));
    let tasks = Arc::new(Tasks::new(Arc::new(Counters::default())));
    let std_sock = UdpSocket::bind((HOST, 0)).expect("bind doq server udp");
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(srv_cfg),
        std_sock,
        tasks.clone(),
    )
    .expect("doq server endpoint");
    let client = Client {
        config: client_cfg,
        name: NAME.to_owned(),
        #[cfg(feature = "transport-quic")]
        protection: PacketProtection::unwrapped(),
        parents: Mutex::new(Vec::new()),
        dns_pool: DnsPoolState::default(),
        windows: Arc::default(),
        protocol: Protocol::Doq,
        #[cfg(feature = "transport-xhttp-h3")]
        native_xmux: None,
        #[cfg(feature = "transport-xhttp-h3")]
        hopping: None,
        quic_general: weneed_config_adapter::NativeQuicGeneralPlan::default(),
        max_streams_per_connection: 0,
        memory_cost: cost,
        ech: None,
        tls_meta: None,
    };
    (client, endpoint, tasks)
}

#[tokio::test]
async fn doq_staggered_probe_bypasses_primary_endpoint_lock_and_degrades_cleanly_under_memory_limit()
{
    tokio::time::timeout(ROUND_TRIP, async {
        let cost = 1_048_576_u64;
        let (client, endpoint, server_tasks) = build_doq_client_and_server(cost);

        // 1. Tight 1x budget: primary blackhole holds the budget and per-endpoint lock for ep0,
        //    while staggered probe for ep1 immediately observes QuicMemoryLimit without blocking
        //    on ep0's lock or recording a terminal rejection.
        let budget = weneed_quic_transport::QuicMemoryBudget::new(cost);
        let registry = ClientRegistry::new(4, 4).with_shared_memory_budget(Arc::clone(&budget));
        let platform = PlatformNetwork::default()
            .with_phase_timeouts(Some(Duration::from_millis(1500)), None);
        let cancel = CancellationToken::new();

        let blackhole = tokio::net::UdpSocket::bind((HOST, 0))
            .await
            .expect("bind doq blackhole");
        let blackhole_addr = blackhole.local_addr().expect("blackhole addr");
        let live_addr = endpoint.local_addr().expect("live doq server addr");

        let dial_ep0 = Dial {
            platform: &platform,
            remote: blackhole_addr,
            detour_domain: None,
            source: None,
            deadline: Instant::now() + BOUND,
            cancel: &cancel,
            scope: None,
        };
        let dial_ep1 = Dial {
            platform: &platform,
            remote: live_addr,
            detour_domain: None,
            source: None,
            deadline: Instant::now() + BOUND,
            cancel: &cancel,
            scope: None,
        };

        let mut ep0_fut = Box::pin(client.with_parent(&registry, &dial_ep0, async |_res| Ok(())));
        // Drive ep0 until it has reserved the 1x memory budget (and entered handshake).
        let ep0_reserved = tokio::select! {
            biased;
            res = &mut ep0_fut => panic!("blackhole ep0 finished unexpectedly early: {res:?}"),
            () = async {
                while budget.used_bytes() < cost {
                    tokio::task::yield_now().await;
                }
            } => true,
        };
        assert!(ep0_reserved);

        // Staggered probe for ep1 must NOT deadlock on ep0's per-endpoint lock and must NOT
        // record a terminal QuicMemoryBudget rejection.
        let probe_err = client
            .with_parent_staggered_probe(&registry, &dial_ep1, async |_res| Ok(()))
            .await
            .expect_err("staggered probe under 1x budget must return QuicMemoryLimit");
        assert_eq!(
            probe_err.kind,
            Kind::Platform(PlatformNetworkError::QuicMemoryLimit)
        );
        assert_eq!(budget.snapshot().rejected_total, 0);

        // Wait for ep0 to hit its 1500ms connect_timeout; deterministic released.await guarantees
        // budget.used_bytes() == 0 immediately upon return.
        let ep0_err = ep0_fut.await.expect_err("blackhole ep0 must time out");
        assert_eq!(ep0_err.kind, Kind::Deadline);
        assert_eq!(
            budget.used_bytes(),
            0,
            "failed DNS dial must release QuicMemoryGuard before returning"
        );

        // Serial retry on ep1 now succeeds cleanly with zero spurious rejections.
        let (res1, srv) = tokio::join!(
            client.with_parent(&registry, &dial_ep1, async |slot| Ok(slot.remote())),
            accept(&endpoint),
        );
        assert_eq!(res1.expect("serial ep1 retry must succeed"), live_addr);
        assert_eq!(budget.snapshot().rejected_total, 0);
        assert_eq!(budget.used_bytes(), cost);

        drop(srv);
        registry.shutdown(DRAIN).await;
        assert_eq!(budget.used_bytes(), 0);
        let snap = registry.snapshot();
        assert!(snap.clean(), "{snap:?}");
        server_tasks
            .close_endpoint(endpoint, 0, Instant::now() + BOUND, true, std::future::pending())
            .await;
    })
    .await
    .expect("doq staggered probe memory-limit test timed out");
}
