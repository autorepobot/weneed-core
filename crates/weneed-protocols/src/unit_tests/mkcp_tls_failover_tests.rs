// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::time::Duration;
use weneed_routing_core::Host;

struct FamilyRejectUdpPolicy {
    reject_v6_with: weneed_platform_net::PlatformPolicyError,
    attempts: Arc<std::sync::Mutex<Vec<weneed_platform_net::PlatformAddressFamily>>>,
}

impl weneed_platform_net::PlatformSocketPolicy for FamilyRejectUdpPolicy {
    fn protect(
        &self,
        descriptor: weneed_platform_net::PlatformSocketDescriptor,
        _socket: weneed_platform_net::PlatformSocketRef<'_>,
    ) -> Result<(), weneed_platform_net::PlatformPolicyError> {
        if descriptor.kind() == weneed_platform_net::PlatformSocketKind::Udp {
            self.attempts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(descriptor.family());
            if descriptor.family() == weneed_platform_net::PlatformAddressFamily::Ipv6 {
                return Err(self.reject_v6_with);
            }
        }
        Ok(())
    }
}

struct DenyAllUdpPolicy {
    attempts: Arc<std::sync::Mutex<usize>>,
}

impl weneed_platform_net::PlatformSocketPolicy for DenyAllUdpPolicy {
    fn protect(
        &self,
        descriptor: weneed_platform_net::PlatformSocketDescriptor,
        _socket: weneed_platform_net::PlatformSocketRef<'_>,
    ) -> Result<(), weneed_platform_net::PlatformPolicyError> {
        if descriptor.kind() == weneed_platform_net::PlatformSocketKind::Udp {
            let mut count = self
                .attempts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *count += 1;
            return Err(weneed_platform_net::PlatformPolicyError::Denied);
        }
        Ok(())
    }
}

fn spawn_mkcp_tls_echo_server(
    server_cfg: Arc<rustls::ServerConfig>,
    options: crate::mkcp::Options,
    stop: CancellationToken,
) -> (
    SocketAddr,
    tokio::sync::oneshot::Receiver<SocketAddr>,
    tokio::task::JoinHandle<()>,
) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let std_sock = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind mKCP test server UDP socket");
    std_sock
        .set_nonblocking(true)
        .expect("set nonblocking on mKCP test server UDP socket");
    let addr = std_sock.local_addr().expect("read mKCP test server addr");
    let (peer_tx, peer_rx) = tokio::sync::oneshot::channel();
    let handle = tokio::spawn(async move {
        let socket = Arc::new(
            tokio::net::UdpSocket::from_std(std_sock)
                .expect("convert mKCP test server UDP socket to tokio"),
        );
        let mut peer_tx = Some(peer_tx);
        let mut session_tx: Option<(
            SocketAddr,
            u16,
            tokio::sync::mpsc::Sender<crate::mkcp::Packet>,
        )> = None;
        let mut driver_task: Option<tokio::task::JoinHandle<()>> = None;
        let mut app_task: Option<tokio::task::JoinHandle<()>> = None;
        let mut buf = vec![0u8; crate::mkcp::MAX_UDP_DATAGRAM];
        loop {
            tokio::select! {
                biased;
                () = stop.cancelled() => break,
                res = socket.recv_from(&mut buf) => {
                    let Ok((len, peer)) = res else {
                        break;
                    };
                    let Some(wire) = buf.get_mut(..len) else {
                        continue;
                    };
                    let Some(packet) = options.codec.decode(wire) else {
                        continue;
                    };
                    if let Some((active_peer, active_conv, tx)) = &session_tx {
                        if *active_peer == peer && *active_conv == packet.conversation {
                            drop(tx.try_send(packet));
                        }
                        continue;
                    }
                    if let Some(tx) = peer_tx.take()
                        && tx.send(peer).is_err()
                    {
                        // Receiver already dropped during test teardown.
                    }
                    let conv = packet.conversation;
                    let (pkt_tx, pkt_rx) = tokio::sync::mpsc::channel(64);
                    if pkt_tx.try_send(packet).is_err() {
                        continue;
                    }
                    let (stream, driver) = crate::mkcp::accept(
                        crate::mkcp::PacketIo::Accepted {
                            socket: Arc::clone(&socket),
                            peer,
                            packets: pkt_rx,
                        },
                        options.clone(),
                        conv,
                        stop.clone(),
                        None,
                    );
                    driver_task = Some(tokio::spawn(async move {
                        let _end = driver.await;
                    }));
                    let cfg = Arc::clone(&server_cfg);
                    app_task = Some(tokio::spawn(async move {
                        let Ok(tls_server) = rustls::ServerConnection::new(cfg) else {
                            return;
                        };
                        let mut tls = crate::reality_async::RustlsAsyncStream::new(
                            stream,
                            tls_server,
                        );
                        if tls.complete_server_handshake().await.is_err() {
                            return;
                        }
                        let mut echo_buf = [0u8; 256];
                        if let Ok(n) = tls.read(&mut echo_buf).await
                            && n > 0
                            && tls.write_all(&echo_buf[..n]).await.is_ok()
                            && tls.flush().await.is_ok()
                        {
                            drop(tls.shutdown().await);
                        }
                    }));
                    session_tx = Some((peer, conv, pkt_tx));
                }
            }
        }
        drop(session_tx);
        if let Some(task) = app_task {
            drop(task.await);
        }
        if let Some(task) = driver_task {
            drop(task.await);
        }
    });
    (addr, peer_rx, handle)
}

#[tokio::test]
async fn mkcp_plain_dial_skips_local_unreachable_interleaved_candidates() {
    let peer = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind loopback mKCP peer");
    let live_v4 = peer.local_addr().expect("read peer local addr");
    let unreachable_v6_1: SocketAddr = "[2001:db8::1]:443".parse().expect("valid v6");
    let unreachable_v6_2: SocketAddr = "[2001:db8::2]:443".parse().expect("valid v6");
    let unreachable_v6_3: SocketAddr = "[2001:db8::3]:443".parse().expect("valid v6");
    let fallback_v4: SocketAddr = "127.0.0.1:444".parse().expect("valid v4");

    // Interleaving [v6_1, v6_2, v6_3, live_v4, fallback_v4] puts v6_1 first, live_v4 second.
    let target = crate::server_resolution::ResolvedServerTarget::Socket {
        addr: unreachable_v6_1,
        candidates: Box::new([
            unreachable_v6_1,
            unreachable_v6_2,
            unreachable_v6_3,
            live_v4,
            fallback_v4,
        ]),
        effective_host: Host::Ip(unreachable_v6_1.ip()),
        scope: None,
    };

    let attempts = Arc::new(std::sync::Mutex::new(Vec::new()));
    let platform = PlatformNetwork::new(
        Arc::new(FamilyRejectUdpPolicy {
            reject_v6_with: weneed_platform_net::PlatformPolicyError::SourceAddressUnavailable,
            attempts: Arc::clone(&attempts),
        }),
        weneed_platform_net::PlatformNetworkCoverage::all(),
    );
    let options = crate::mkcp::Options::from_plan(&weneed_config_adapter::MkcpPlan::default());
    let drivers = crate::mkcp::client::ClientDrivers::new(4);
    let owner = drivers.handle();
    let monitor = drivers.monitor();
    let cancel = CancellationToken::new();

    let (stream, _lease) = super::super::helpers::dial_mkcp_target_with_sources(
        &platform,
        &target,
        MkcpDialSources::default(),
        &options,
        &owner,
        Instant::now() + Duration::from_secs(5),
        &cancel,
    )
    .await
    .expect("mKCP plain dial should skip unreachable IPv6 and connect to interleaved IPv4");
    drop(stream);
    cancel.cancel();
    drivers.shutdown(Duration::from_secs(2)).await;

    let snap = monitor.snapshot();
    assert!(snap.clean(), "expected clean mKCP driver shutdown: {snap:?}");
    assert_eq!(snap.started, 1);
    assert_eq!(snap.joined, 1);

    let recorded = attempts
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert!(
        recorded.ends_with(&[weneed_platform_net::PlatformAddressFamily::Ipv4]),
        "expected IPv4 candidate to win after IPv6 skip, recorded: {recorded:?}"
    );
    assert!(
        recorded.len() <= 2,
        "must advance directly from first IPv6 candidate to interleaved IPv4 candidate: {recorded:?}"
    );
}

#[tokio::test]
async fn mkcp_plain_dial_caps_failover_candidates_at_four() {
    let unreachable_v6_1: SocketAddr = "[2001:db8::1]:443".parse().expect("valid v6");
    let unreachable_v6_2: SocketAddr = "[2001:db8::2]:443".parse().expect("valid v6");
    let unreachable_v6_3: SocketAddr = "[2001:db8::3]:443".parse().expect("valid v6");
    let unreachable_v6_4: SocketAddr = "[2001:db8::4]:443".parse().expect("valid v6");
    let unreachable_v6_5: SocketAddr = "[2001:db8::5]:443".parse().expect("valid v6");
    let options = crate::mkcp::Options::from_plan(&weneed_config_adapter::MkcpPlan::default());
    let cap_target = crate::server_resolution::ResolvedServerTarget::Socket {
        addr: unreachable_v6_1,
        candidates: Box::new([
            unreachable_v6_1,
            unreachable_v6_2,
            unreachable_v6_3,
            unreachable_v6_4,
            unreachable_v6_5,
        ]),
        effective_host: Host::Ip(unreachable_v6_1.ip()),
        scope: None,
    };
    let cap_attempts = Arc::new(std::sync::Mutex::new(Vec::new()));
    let cap_platform = PlatformNetwork::new(
        Arc::new(FamilyRejectUdpPolicy {
            reject_v6_with: weneed_platform_net::PlatformPolicyError::SourceAddressUnavailable,
            attempts: Arc::clone(&cap_attempts),
        }),
        weneed_platform_net::PlatformNetworkCoverage::all(),
    );
    let drivers_cap = crate::mkcp::client::ClientDrivers::new(4);
    assert!(
        super::super::helpers::dial_mkcp_target_with_sources(
            &cap_platform,
            &cap_target,
            MkcpDialSources::default(),
            &options,
            &drivers_cap.handle(),
            Instant::now() + Duration::from_secs(5),
            &CancellationToken::new(),
        )
        .await
        .is_err()
    );
    let cap_recorded = cap_attempts
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .len();
    assert!(
        cap_recorded <= crate::dial_failover::MAX_FAILOVER_CANDIDATES,
        "candidate attempts must be capped at 4, saw {cap_recorded}"
    );
}

#[tokio::test]
async fn mkcp_plain_dial_stops_immediately_on_hard_policy_denial() {
    let peer = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind loopback mKCP peer");
    let live_v4 = peer.local_addr().expect("read peer local addr");
    let fallback_v4: SocketAddr = "127.0.0.1:444".parse().expect("valid v4");
    let options = crate::mkcp::Options::from_plan(&weneed_config_adapter::MkcpPlan::default());
    let denied_attempts = Arc::new(std::sync::Mutex::new(0usize));
    let denied_platform = PlatformNetwork::new(
        Arc::new(DenyAllUdpPolicy {
            attempts: Arc::clone(&denied_attempts),
        }),
        weneed_platform_net::PlatformNetworkCoverage::all(),
    );
    let denied_target = crate::server_resolution::ResolvedServerTarget::Socket {
        addr: live_v4,
        candidates: Box::new([live_v4, fallback_v4]),
        effective_host: Host::Ip(live_v4.ip()),
        scope: None,
    };
    let drivers_denied = crate::mkcp::client::ClientDrivers::new(4);
    let err = super::super::helpers::dial_mkcp_target_with_sources(
        &denied_platform,
        &denied_target,
        MkcpDialSources::default(),
        &options,
        &drivers_denied.handle(),
        Instant::now() + Duration::from_secs(5),
        &CancellationToken::new(),
    )
    .await
    .err()
    .expect("hard policy Denied must fail without advancing");
    assert_eq!(
        err.kind,
        Kind::Platform(PlatformNetworkError::PolicyDenied {
            reason: weneed_platform_net::PlatformPolicyError::Denied,
        }),
        "expected PolicyDenied::Denied on hard denial"
    );
    assert_eq!(
        *denied_attempts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
        1,
        "hard policy denial must stop after first candidate"
    );
}

#[tokio::test]
async fn mkcp_tls_failover_switches_on_handshake_failure_without_leaking_drivers_or_sockets() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let (good_server_cfg, client) = super::tests::test_tls_configs(&rustls::version::TLS13);
    // Generate an independent untrusted certificate so candidate 0 deterministically fails TLS auth.
    let (untrusted_server_cfg, _) = super::tests::test_tls_configs(&rustls::version::TLS13);

    let options = crate::mkcp::Options::from_plan(&weneed_config_adapter::MkcpPlan::default());
    let srv_stop = CancellationToken::new();
    let (bad_addr, bad_peer_rx, bad_srv) =
        spawn_mkcp_tls_echo_server(untrusted_server_cfg, options.clone(), srv_stop.clone());
    let (good_addr, _good_peer_rx, good_srv) =
        spawn_mkcp_tls_echo_server(good_server_cfg, options.clone(), srv_stop.clone());

    let unreachable_v6: SocketAddr = "[2001:db8::42]:443".parse().expect("valid v6");
    // Interleaved order with FamilyRejectUdpPolicy:
    //   0: unreachable_v6 (0ms local-unreachable skip)
    //   1: bad_addr (mKCP connects, TLS fails cert verification, driver torn down synchronously)
    //   2: good_addr (mKCP + TLS succeeds)
    let target = crate::server_resolution::ResolvedServerTarget::Socket {
        addr: unreachable_v6,
        candidates: Box::new([unreachable_v6, bad_addr, good_addr]),
        effective_host: Host::Ip(unreachable_v6.ip()),
        scope: None,
    };

    let attempts = Arc::new(std::sync::Mutex::new(Vec::new()));
    let platform = PlatformNetwork::new(
        Arc::new(FamilyRejectUdpPolicy {
            reject_v6_with: weneed_platform_net::PlatformPolicyError::SourceAddressUnavailable,
            attempts: Arc::clone(&attempts),
        }),
        weneed_platform_net::PlatformNetworkCoverage::all(),
    );
    let drivers = crate::mkcp::client::ClientDrivers::new(4);
    let owner = drivers.handle();
    let monitor = drivers.monitor();
    let facts = Arc::new(RawSessionFacts::new());
    let counters = RawCounters::default();
    let cancel = CancellationToken::new();

    let mut io = client
        .authenticate_mkcp_with_sources(
            &platform,
            &target,
            MkcpDialSources::default(),
            &options,
            &owner,
            TlsHandshakeContext {
                deadline: Instant::now() + Duration::from_secs(10),
                cancel: &cancel,
                facts: &facts,
                counters: &counters,
            },
        )
        .await
        .expect("mKCP+TLS should skip unreachable v6 and failed TLS candidate to succeed on good server");

    // Verify candidate 0 actually reached the bad TLS server AND its client UDP port is ALREADY released.
    let bad_client_ephemeral = tokio::time::timeout(Duration::from_secs(3), bad_peer_rx)
        .await
        .expect("bad TLS server should observe client packet before timeout")
        .expect("bad TLS server should report client peer addr");
    drop(
        std::net::UdpSocket::bind(bad_client_ephemeral)
            .expect("failed candidate mKCP UDP socket must already be closed and rebindable"),
    );

    // Only the winning session's driver was spawned into ClientDrivers (zero leaked/failed probe tasks).
    let live_snap = monitor.snapshot();
    assert_eq!(
        live_snap.started, 1,
        "only the winning mKCP+TLS driver should be registered: {live_snap:?}"
    );
    assert_eq!(
        live_snap.failed, 0,
        "failed probe must not pollute driver snapshot: {live_snap:?}"
    );
    assert_eq!(live_snap.aborted, 0);
    assert_eq!(live_snap.panicked, 0);
    assert_eq!(live_snap.outstanding(), 1);

    // Facts reflect clean winning session with no stale transport_dropped_at or first_failure.
    let fact_snap = facts.snapshot();
    assert_eq!(fact_snap.negotiated_tls_version, Some(u16::from(TLSv1_3)));
    assert!(
        fact_snap.first_failure.is_none(),
        "winning failover session must not retain failure: {fact_snap:?}"
    );
    assert!(
        fact_snap.transport_dropped_at.is_none(),
        "winning failover session must not retain dropped timestamp from failed candidate: {fact_snap:?}"
    );

    // Application traffic over the winning mKCP+TLS session succeeds end-to-end.
    let payload = b"mkcp-tls-failover-roundtrip";
    io.write_all(payload)
        .await
        .expect("write over winning mKCP+TLS");
    io.flush().await.expect("flush winning mKCP+TLS");
    let mut echoed = vec![0u8; payload.len()];
    io.read_exact(&mut echoed)
        .await
        .expect("read echo over winning mKCP+TLS");
    assert_eq!(echoed, payload);

    drop(io);
    cancel.cancel();
    srv_stop.cancel();
    drivers.shutdown(Duration::from_secs(3)).await;
    bad_srv.await.expect("join bad mKCP+TLS test server");
    good_srv.await.expect("join good mKCP+TLS test server");

    let final_snap = monitor.snapshot();
    assert!(
        final_snap.clean(),
        "expected zero leaked tasks/sockets on final mKCP snapshot: {final_snap:?}"
    );
    assert_eq!(final_snap.started, 1);
    assert_eq!(final_snap.joined, 1);
    assert_eq!(final_snap.failed, 0);
}

#[tokio::test]
async fn mkcp_tls_failover_recovers_from_silent_blackhole_candidate_with_zero_leaks() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let (good_server_cfg, client) = super::tests::test_tls_configs(&rustls::version::TLS13);
    let options = crate::mkcp::Options::from_plan(&weneed_config_adapter::MkcpPlan::default());
    let srv_stop = CancellationToken::new();

    // Candidate 0 silently drops all UDP datagrams (simulating a blackholed IP).
    let blackhole = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind blackhole UDP socket");
    let blackhole_addr = blackhole.local_addr().expect("blackhole local addr");
    let (bh_peer_tx, bh_peer_rx) = tokio::sync::oneshot::channel();
    let bh_stop = srv_stop.clone();
    let bh_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let mut tx = Some(bh_peer_tx);
        loop {
            tokio::select! {
                biased;
                () = bh_stop.cancelled() => break,
                res = blackhole.recv_from(&mut buf) => {
                    let Ok((_, peer)) = res else {
                        break;
                    };
                    if let Some(sender) = tx.take()
                        && sender.send(peer).is_err()
                    {
                        // Receiver already dropped during test teardown.
                    }
                }
            }
        }
    });

    let (good_addr, _good_peer_rx, good_srv) =
        spawn_mkcp_tls_echo_server(good_server_cfg, options.clone(), srv_stop.clone());

    let target = crate::server_resolution::ResolvedServerTarget::Socket {
        addr: blackhole_addr,
        candidates: Box::new([blackhole_addr, good_addr]),
        effective_host: Host::Ip(blackhole_addr.ip()),
        scope: None,
    };
    let platform =
        PlatformNetwork::default().with_phase_timeouts(None, Some(Duration::from_secs(2)));
    let drivers = crate::mkcp::client::ClientDrivers::new(4);
    let owner = drivers.handle();
    let monitor = drivers.monitor();
    let facts = Arc::new(RawSessionFacts::new());
    let counters = RawCounters::default();
    let cancel = CancellationToken::new();

    let mut io = client
        .authenticate_mkcp_with_sources(
            &platform,
            &target,
            MkcpDialSources::default(),
            &options,
            &owner,
            TlsHandshakeContext {
                deadline: Instant::now() + Duration::from_secs(10),
                cancel: &cancel,
                facts: &facts,
                counters: &counters,
            },
        )
        .await
        .expect("mKCP+TLS should time out blackhole candidate and succeed on second candidate");

    let bh_client_ephemeral = tokio::time::timeout(Duration::from_secs(3), bh_peer_rx)
        .await
        .expect("blackhole socket should observe client datagram before timeout")
        .expect("blackhole task should report client peer addr");
    drop(
        std::net::UdpSocket::bind(bh_client_ephemeral)
            .expect("timed-out blackhole candidate mKCP UDP socket must already be closed"),
    );

    let live_snap = monitor.snapshot();
    assert_eq!(live_snap.started, 1);
    assert_eq!(live_snap.failed, 0);
    assert_eq!(live_snap.outstanding(), 1);

    let payload = b"mkcp-tls-blackhole-failover";
    io.write_all(payload)
        .await
        .expect("write over winning mKCP+TLS");
    io.flush().await.expect("flush winning mKCP+TLS");
    let mut echoed = vec![0u8; payload.len()];
    io.read_exact(&mut echoed)
        .await
        .expect("read echo over winning mKCP+TLS");
    assert_eq!(echoed, payload);

    drop(io);
    cancel.cancel();
    srv_stop.cancel();
    drivers.shutdown(Duration::from_secs(3)).await;
    bh_task.await.expect("join blackhole task");
    good_srv.await.expect("join good mKCP+TLS server");

    let final_snap = monitor.snapshot();
    assert!(
        final_snap.clean(),
        "expected clean final mKCP snapshot: {final_snap:?}"
    );
    assert_eq!(final_snap.started, 1);
    assert_eq!(final_snap.joined, 1);
    assert_eq!(final_snap.failed, 0);
}
