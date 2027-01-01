// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;

use super::*;

struct FixedPathTestPolicy {
    invalidate_on_protect: Option<crate::NetworkAuthority>,
}

impl PlatformSocketPolicy for FixedPathTestPolicy {
    fn requires_network_path(&self) -> bool {
        true
    }
    fn validate_network_path(
        &self,
        path: &crate::NetworkPath,
    ) -> Result<(), PlatformPolicyError> {
        if path.id == crate::PathId(7) && path.local_address == Some(Ipv4Addr::LOCALHOST.into())
        {
            Ok(())
        } else {
            Err(PlatformPolicyError::Denied)
        }
    }
    fn protect(
        &self,
        _descriptor: PlatformSocketDescriptor,
        _socket: PlatformSocketRef<'_>,
    ) -> Result<(), PlatformPolicyError> {
        if let Some(authority) = &self.invalidate_on_protect {
            authority
                .apply_snapshot(fixed_path_test_snapshot(2, false))
                .unwrap();
        }
        Ok(())
    }
}

fn fixed_path_test_snapshot(sequence: u64, available: bool) -> crate::NetworkSourceSnapshot {
    crate::NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: sequence,
        default_ipv4: available.then_some(crate::PathId(7)),
        paths: vec![
            crate::NetworkPath::new(crate::PathId(7), Some(Ipv4Addr::LOCALHOST.into()))
                .with_available(available),
        ],
        resolver_view: 0,
    }
}

fn fixed_path_test_network(invalidate: bool) -> PlatformNetwork {
    let authority =
        crate::NetworkAuthority::from_snapshot(fixed_path_test_snapshot(1, true)).unwrap();
    PlatformNetwork::new(
        Arc::new(FixedPathTestPolicy {
            invalidate_on_protect: invalidate.then(|| authority.clone()),
        }),
        PlatformNetworkCoverage::all(),
    )
    .with_network_authority(authority)
}

#[test]
fn nonfixed_scoped_dns_keeps_wildcard_source_contract() {
    let authority = crate::NetworkAuthority::from_snapshot(crate::NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: 1,
        default_ipv4: Some(crate::PathId(7)),
        paths: vec![crate::NetworkPath::new(
            crate::PathId(7),
            Some(Ipv4Addr::new(127, 0, 0, 2).into()),
        )],
        resolver_view: 0,
    })
    .unwrap();
    let scope = authority.resolver_scope();
    let network = PlatformNetwork::default().with_network_authority(authority);
    let (socket, lease) = network
        .create_bound_udp_for_query_scoped(
            PlatformNetworkPurpose::DnsClassicUdp,
            "0.0.0.0:0".parse().unwrap(),
            deadline(),
            &CancellationToken::new(),
            Some(scope),
        )
        .unwrap();
    assert!(socket.local_addr().unwrap().ip().is_unspecified());
    assert!(lease.is_none());
    assert_eq!(network.network_authority().snapshot().active_leases, 0);
}

#[tokio::test]
async fn fixed_tcp_path_loss_is_distinct_from_caller_cancellation() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    for path_loss in [false, true] {
        let network = fixed_path_test_network(false);
        let cancellation = CancellationToken::new();
        let attempt = network
            .begin_tcp_connect(
                PlatformNetworkPurpose::DnsTcp,
                listener.local_addr().unwrap(),
                None,
                deadline(),
                &cancellation,
            )
            .unwrap();
        if path_loss {
            network
                .network_authority()
                .apply_snapshot(fixed_path_test_snapshot(2, false))
                .unwrap();
        } else {
            cancellation.cancel();
        }
        let error = attempt
            .finish_tokio_wait(
                deadline(),
                || check_lifetime(deadline(), &cancellation),
                std::future::pending::<()>(),
            )
            .await
            .unwrap_err();
        assert_eq!(
            error,
            if path_loss {
                PlatformNetworkError::NetworkAdmission(
                    crate::NetworkAdmissionError::StaleCandidate,
                )
            } else {
                PlatformNetworkError::Cancelled
            }
        );
        assert_eq!(network.network_authority().snapshot().active_leases, 0);
    }
}

#[test]
fn fixed_dns_old_scope_rejected_before_any_physical_socket() {
    let network = fixed_path_test_network(false);
    let scope = network.network_authority().resolver_scope();
    let mut changed = fixed_path_test_snapshot(2, true);
    changed.resolver_view = 1;
    network.network_authority().apply_snapshot(changed).unwrap();
    let error = network
        .create_bound_udp_for_query_scoped(
            PlatformNetworkPurpose::DnsClassicUdp,
            "0.0.0.0:0".parse().unwrap(),
            deadline(),
            &CancellationToken::new(),
            Some(scope),
        )
        .unwrap_err();
    assert_eq!(
        error,
        PlatformNetworkError::NetworkAdmission(
            crate::NetworkAdmissionError::StaleResolverScope
        )
    );
    assert_eq!(network.report().sockets_created(), 0);
    assert_eq!(network.network_authority().snapshot().active_leases, 0);
}

#[test]
fn fixed_dns_udp_uses_selected_source_and_holds_cancellable_lease() {
    let network = fixed_path_test_network(false);
    let (socket, lease) = network
        .create_bound_udp_for_query(
            PlatformNetworkPurpose::DnsClassicUdp,
            "0.0.0.0:0".parse().unwrap(),
            deadline(),
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(
        socket.local_addr().unwrap().ip(),
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );
    let lease = lease.unwrap();
    assert_eq!(network.network_authority().snapshot().active_leases, 1);
    network
        .network_authority()
        .apply_snapshot(fixed_path_test_snapshot(2, false))
        .unwrap();
    assert!(lease.is_cancelled());
    drop((socket, lease));
    assert_eq!(network.network_authority().snapshot().active_leases, 0);
}

#[test]
fn fixed_dns_rejects_conflicting_source_and_wrong_family_before_create() {
    let network = fixed_path_test_network(false);
    for (address, expected) in [
        ("127.0.0.2:0", PlatformNetworkError::SourceSelectionConflict),
        ("[::]:0", PlatformNetworkError::SourceFamilyMismatch),
    ] {
        assert_eq!(
            network
                .create_bound_udp(
                    PlatformNetworkPurpose::DnsClassicUdp,
                    address.parse().unwrap(),
                    deadline(),
                    &CancellationToken::new()
                )
                .unwrap_err(),
            expected
        );
    }
    assert_eq!(network.report().sockets_created(), 0);
    assert_eq!(network.network_authority().snapshot().active_leases, 0);
}

#[test]
fn fixed_path_invalidated_during_protect_never_binds_or_connects() {
    for udp in [false, true] {
        let network = fixed_path_test_network(true);
        let cancellation = CancellationToken::new();
        let error = if udp {
            network
                .create_bound_udp(
                    PlatformNetworkPurpose::DnsClassicUdp,
                    "0.0.0.0:0".parse().unwrap(),
                    deadline(),
                    &cancellation,
                )
                .map(drop)
                .unwrap_err()
        } else {
            network
                .connect_tcp(
                    PlatformNetworkPurpose::DnsTcp,
                    "127.0.0.1:9".parse().unwrap(),
                    None,
                    deadline(),
                    Duration::from_millis(1),
                    &cancellation,
                )
                .map(drop)
                .unwrap_err()
        };
        assert!(matches!(
            error,
            PlatformNetworkError::NetworkAdmission(
                crate::NetworkAdmissionError::StaleCandidate
            )
        ));
        assert_eq!(network.report().sockets_created(), 1);
        assert_eq!(network.report().sockets_bound(), 0);
        assert_eq!(network.report().connects_started(), 0);
        assert_eq!(network.network_authority().snapshot().active_leases, 0);
    }
}

#[test]
fn fixed_dns_tcp_business_and_stop_remain_instance_scoped() {
    use std::io::{Read, Write};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = listener.local_addr().unwrap();
    let peer = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut request = [0; 4];
        socket.read_exact(&mut request).unwrap();
        assert_eq!(&request, b"dns!");
        socket.write_all(b"ack!").unwrap();
    });
    let stopped = fixed_path_test_network(false);
    let sibling = fixed_path_test_network(false);
    stopped.network_authority().stop();
    assert!(matches!(
        stopped.connect_tcp(
            PlatformNetworkPurpose::DnsTcp,
            target,
            None,
            deadline(),
            Duration::from_millis(1),
            &CancellationToken::new()
        ),
        Err(PlatformNetworkError::NetworkAdmission(
            crate::NetworkAdmissionError::Stopped
        ))
    ));
    let mut socket = sibling
        .connect_tcp(
            PlatformNetworkPurpose::DnsTcp,
            target,
            None,
            deadline(),
            Duration::from_millis(1),
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(
        socket.local_addr().unwrap().ip(),
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    socket.write_all(b"dns!").unwrap();
    let mut response = [0; 4];
    socket.read_exact(&mut response).unwrap();
    assert_eq!(&response, b"ack!");
    peer.join().unwrap();
    assert_eq!(sibling.network_authority().snapshot().active_leases, 0);
}

#[derive(Clone, Copy)]
enum PolicyBehavior {
    Allow,
    Deny,
    Panic,
}

struct RecordingPolicy {
    behavior: PolicyBehavior,
    calls: AtomicUsize,
    observations: Mutex<Vec<(PlatformSocketDescriptor, Option<SocketAddr>, u64)>>,
}

impl RecordingPolicy {
    fn new(behavior: PolicyBehavior) -> Self {
        Self {
            behavior,
            calls: AtomicUsize::new(0),
            observations: Mutex::new(Vec::new()),
        }
    }
}

impl PlatformSocketPolicy for RecordingPolicy {
    fn protect(
        &self,
        descriptor: PlatformSocketDescriptor,
        socket: PlatformSocketRef<'_>,
    ) -> Result<(), PlatformPolicyError> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        self.observations.lock().unwrap().push((
            descriptor,
            socket.local_addr().ok().flatten(),
            {
                #[cfg(windows)]
                {
                    raw_socket_to_u64(socket.raw_socket())
                }
                #[cfg(unix)]
                {
                    u64::try_from(socket.raw_fd())
                        .expect("a live Unix socket has a nonnegative descriptor")
                }
            },
        ));
        match self.behavior {
            PolicyBehavior::Allow => Ok(()),
            PolicyBehavior::Deny => Err(PlatformPolicyError::Denied),
            PolicyBehavior::Panic => panic!("private policy panic payload"),
        }
    }
}

fn all_coverage() -> PlatformNetworkCoverage {
    let coverage = PlatformNetworkCoverage::none()
        .with(PlatformNetworkPurpose::FreedomTcp)
        .with(PlatformNetworkPurpose::RealityTcp)
        .with(PlatformNetworkPurpose::DnsClassicUdp)
        .with(PlatformNetworkPurpose::DnsTcp)
        .with(PlatformNetworkPurpose::DohTcp);
    #[cfg(feature = "experimental-vless-raw-async")]
    let coverage = coverage
        .with(PlatformNetworkPurpose::VlessRawTcp)
        .with(PlatformNetworkPurpose::TrojanRawTcp)
        .with(PlatformNetworkPurpose::VmessRawTcp)
        .with(PlatformNetworkPurpose::ShadowsocksRawTcp);
    #[cfg(feature = "transport-anytls")]
    let coverage = coverage.with(PlatformNetworkPurpose::AnyTlsTcp);
    #[cfg(feature = "transport-hysteria2")]
    let coverage = coverage.with(PlatformNetworkPurpose::Hysteria2Udp);
    #[cfg(feature = "transport-tuic")]
    let coverage = coverage.with(PlatformNetworkPurpose::TuicUdp);
    coverage
}

#[cfg(feature = "transport-anytls")]
#[test]
fn anytls_coverage_is_independent_from_vless_raw() {
    let coverage = PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::AnyTlsTcp);
    assert!(coverage.supports(PlatformNetworkPurpose::AnyTlsTcp));
    assert!(!coverage.supports(PlatformNetworkPurpose::VlessRawTcp));
    assert!(all_coverage().supports(PlatformNetworkPurpose::AnyTlsTcp));
    assert!(PlatformNetworkCoverage::all().supports(PlatformNetworkPurpose::AnyTlsTcp));
}

#[cfg(all(
    feature = "transport-anytls",
    feature = "transport-hysteria2",
    feature = "transport-tuic"
))]
#[test]
fn granting_one_proxy_protocol_never_grants_another_protocol() {
    let purposes = [
        PlatformNetworkPurpose::VlessRawTcp,
        PlatformNetworkPurpose::AnyTlsTcp,
        PlatformNetworkPurpose::Hysteria2Udp,
        PlatformNetworkPurpose::TuicUdp,
        PlatformNetworkPurpose::TrojanRawTcp,
        PlatformNetworkPurpose::VmessRawTcp,
        PlatformNetworkPurpose::ShadowsocksRawTcp,
    ];
    for granted in purposes {
        let coverage = PlatformNetworkCoverage::none().with(granted);
        for requested in purposes {
            assert_eq!(
                coverage.supports(requested),
                granted == requested,
                "grant {granted:?} must not implicitly cover {requested:?}"
            );
            assert!(PlatformNetworkCoverage::all().supports(requested));
        }
    }
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(2)
}

#[cfg(feature = "transport-xhttp")]
#[tokio::test]
async fn xhttp_platform_dial_checks_endpoint_and_request_before_socket_and_after_policy() {
    use crate::hooks::PlatformCancellationSet;
    for token in 0..2 {
        let tokens = [CancellationToken::new(), CancellationToken::new()];
        let network = PlatformNetwork::new(
            Arc::new(RecordingPolicy::new(PolicyBehavior::Allow)),
            all_coverage(),
        );
        tokens[token].cancel();
        let cancellation = PlatformCancellationSet::from_tokens(tokens);
        let result = network
            .connect_tcp_platform_event_with_lease_scoped(
                PlatformNetworkPurpose::VlessRawTcp,
                "127.0.0.1:9".parse().unwrap(),
                None,
                deadline(),
                &cancellation,
                None,
                false,
                false,
            )
            .await;
        assert_eq!(result.err(), Some(PlatformNetworkError::Cancelled));
        assert_eq!(network.report(), PlatformNetworkReport::default());
        assert_eq!(network.inner.next_attempt.load(Ordering::Acquire), 0);
    }

    for token in 0..2 {
        let tokens = [CancellationToken::new(), CancellationToken::new()];
        let policy = LifetimeBoundaryPolicy {
            cancellation: tokens[token].clone(),
            expires_at: None,
        };
        let network = PlatformNetwork::new(Arc::new(policy), all_coverage());
        let cancellation = PlatformCancellationSet::from_tokens(tokens);
        let error = network
            .connect_tcp_platform_event_with_lease_scoped(
                PlatformNetworkPurpose::VlessRawTcp,
                "127.0.0.1:9".parse().unwrap(),
                None,
                deadline(),
                &cancellation,
                None,
                false,
                false,
            )
            .await
            .err()
            .unwrap();
        assert_eq!(error, PlatformNetworkError::Cancelled);
        assert_lifetime_failure_accounting(
            &network,
            FailureOrigin::BeginTcpLifetime,
            error,
            0,
        );
        assert_eq!(network.inner.next_attempt.load(Ordering::Acquire), 1);
    }
}

#[cfg(all(windows, feature = "transport-xhttp"))]
#[tokio::test]
async fn xhttp_platform_pending_connect_releases_the_socket_after_cancel_deadline_or_drop() {
    use std::future::poll_fn;
    use std::task::Poll;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
    socket
        .bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into())
        .unwrap();
    let address = socket.local_addr().unwrap().as_socket().unwrap();
    let policy = Arc::new(RecordingPolicy::new(PolicyBehavior::Allow));
    let network = PlatformNetwork::new(Arc::clone(&policy), all_coverage());
    let untouched = PlatformNetwork::default();
    for step in 0..3 {
        let cancel = CancellationToken::new();
        let end = if step == 2 {
            Instant::now() + Duration::from_millis(250)
        } else {
            deadline()
        };
        let mut pending = Box::pin(network.connect_tcp_platform_event_with_lease_scoped(
            PlatformNetworkPurpose::VlessRawTcp,
            address,
            None,
            end,
            &cancel,
            None,
            false,
            false,
        ));
        poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert_eq!(network.report().connects_started(), step + 1);
        match step {
            0 => drop(pending),
            1 => {
                cancel.cancel();
                assert_eq!(pending.await.err(), Some(PlatformNetworkError::Cancelled));
            }
            _ => assert_eq!(
                pending.await.err(),
                Some(PlatformNetworkError::DeadlineExceeded)
            ),
        }
        assert_eq!(network.report().failures(), step + 1);
        assert_eq!(network.report().connects_completed(), 0);
    }
    drop(socket);
    let listener = tokio::net::TcpListener::bind(address).await.unwrap();
    let cancel = CancellationToken::new();
    let (connected, remote) = tokio::join!(
        network.connect_tcp_platform_event_with_lease_scoped(
            PlatformNetworkPurpose::VlessRawTcp,
            address,
            None,
            deadline(),
            &cancel,
            None,
            false,
            false
        ),
        listener.accept(),
    );
    let (PlatformTcpStream::Connected(mut connected), _lease) = connected.unwrap() else {
        panic!("unexpected deferred TFO")
    };
    let (mut remote, _) = remote.unwrap();
    connected.write_all(b"ok").await.unwrap();
    let mut bytes = [0; 2];
    remote.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"ok");
    drop((connected, remote));
    let report = network.report();
    assert_eq!(report.connects_started(), 4);
    assert_eq!(report.connects_completed(), 1);
    assert_eq!(report.failures(), 3);
    let observed = policy.observations.lock().unwrap();
    let attempts: Vec<_> = observed
        .iter()
        .map(|(descriptor, _, _)| descriptor.attempt_id())
        .collect();
    assert_eq!(attempts, [1, 2, 3, 4]);
    assert_eq!(untouched.report(), PlatformNetworkReport::default());
}

#[cfg(feature = "experimental-h1-async")]
#[test]
fn experimental_failure_classes_preserve_totals_and_instance_isolation() {
    let network = PlatformNetwork::default();
    let untouched = PlatformNetwork::default();
    let events = [
        (FailureOrigin::Begin, PlatformNetworkError::Cancelled),
        (FailureOrigin::FinishSync, PlatformNetworkError::Cancelled),
        (FailureOrigin::FinishTokio, PlatformNetworkError::Cancelled),
        (
            FailureOrigin::FinishSync,
            PlatformNetworkError::DeadlineExceeded,
        ),
        (
            FailureOrigin::Begin,
            PlatformNetworkError::Connect {
                kind: PlatformIoErrorKind::AddressNotAvailable,
            },
        ),
        (
            FailureOrigin::FinishTokio,
            PlatformNetworkError::Wait {
                kind: PlatformIoErrorKind::Other,
            },
        ),
        (
            FailureOrigin::Begin,
            PlatformNetworkError::PolicyDenied {
                reason: PlatformPolicyError::Denied,
            },
        ),
    ];
    std::thread::scope(|scope| {
        for _ in 0..4 {
            let counters = &network.inner.counters;
            scope.spawn(move || {
                for _ in 0..8 {
                    for (origin, error) in events {
                        assert_eq!(counters.fail(origin, error), error);
                    }
                }
            });
        }
    });
    let snapshot = network.experimental_failure_snapshot();
    assert_eq!(
        snapshot,
        vec![
            ("begin", "cancelled", 32),
            ("begin", "connect.address_not_available", 32),
            ("begin", "policy.denied", 32),
            ("finish_sync", "cancelled", 32),
            ("finish_sync", "deadline_exceeded", 32),
            ("finish_tokio", "cancelled", 32),
            ("finish_tokio", "wait.other", 32),
        ]
    );
    assert_eq!(
        snapshot.iter().map(|(_, _, count)| count).sum::<usize>(),
        network.report().failures()
    );
    assert_eq!(network.report().failures(), 224);
    assert_eq!(untouched.report(), PlatformNetworkReport::default());
    assert_eq!(
        untouched.experimental_failure_snapshot(),
        Vec::<(&str, &str, usize)>::new()
    );
}

struct LifetimeBoundaryPolicy {
    cancellation: CancellationToken,
    expires_at: Option<Instant>,
}

impl PlatformSocketPolicy for LifetimeBoundaryPolicy {
    fn protect(
        &self,
        _descriptor: PlatformSocketDescriptor,
        socket: PlatformSocketRef<'_>,
    ) -> Result<(), PlatformPolicyError> {
        if let Some(address) = socket.local_addr().ok().flatten() {
            assert_eq!(address.port(), 0, "policy must run before bind");
        }
        if let Some(expires_at) = self.expires_at {
            while let Some(remaining) = expires_at.checked_duration_since(Instant::now()) {
                std::thread::sleep(remaining);
            }
        } else {
            self.cancellation.cancel();
        }
        Ok(())
    }
}

fn assert_lifetime_failure_accounting(
    network: &PlatformNetwork,
    origin: FailureOrigin,
    error: PlatformNetworkError,
    started: usize,
) {
    assert_eq!(
        network.report(),
        PlatformNetworkReport {
            sockets_created: 1,
            policy_calls: 1,
            sockets_protected: 1,
            sockets_bound: started,
            connects_started: started,
            connects_completed: 0,
            failures: 1,
        }
    );
    let untouched = PlatformNetwork::default();
    assert_eq!(untouched.report(), PlatformNetworkReport::default());
    #[cfg(feature = "experimental-h1-async")]
    {
        assert_eq!(
            network.experimental_failure_snapshot(),
            vec![(origin.label(), failure_category(error), 1)]
        );
        assert_eq!(untouched.experimental_failure_snapshot(), Vec::new());
    }
    #[cfg(not(feature = "experimental-h1-async"))]
    let _ = (origin, error);
}

#[test]
fn tcp_begin_lifetime_failures_count_at_policy_return() {
    for cancelled in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let cancellation = CancellationToken::new();
        let expires_at =
            (!cancelled).then(|| Instant::now() + Duration::from_millis(250));
        let network = PlatformNetwork::new(
            Arc::new(LifetimeBoundaryPolicy {
                cancellation: cancellation.clone(),
                expires_at,
            }),
            all_coverage(),
        );
        let error = network
            .begin_tcp_connect(
                PlatformNetworkPurpose::FreedomTcp,
                listener.local_addr().unwrap(),
                None,
                expires_at.unwrap_or_else(deadline),
                &cancellation,
            )
            .err()
            .expect("policy must end the lifetime of a created socket");
        assert_eq!(
            error,
            if cancelled {
                PlatformNetworkError::Cancelled
            } else {
                PlatformNetworkError::DeadlineExceeded
            }
        );
        assert_lifetime_failure_accounting(
            &network,
            FailureOrigin::BeginTcpLifetime,
            error,
            0,
        );
    }
}

#[test]
fn tcp_finish_initial_lifetime_failures_count_after_begin() {
    for cancelled in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let cancellation = CancellationToken::new();
        let network = PlatformNetwork::default();
        let attempt = network
            .begin_tcp_connect(
                PlatformNetworkPurpose::FreedomTcp,
                listener.local_addr().unwrap(),
                None,
                deadline(),
                &cancellation,
            )
            .unwrap();
        let finish_deadline = if cancelled {
            cancellation.cancel();
            deadline()
        } else {
            Instant::now()
        };
        let error = attempt
            .finish(finish_deadline, Duration::from_millis(1), &cancellation)
            .unwrap_err();
        assert_eq!(
            error,
            if cancelled {
                PlatformNetworkError::Cancelled
            } else {
                PlatformNetworkError::DeadlineExceeded
            }
        );
        assert_lifetime_failure_accounting(
            &network,
            FailureOrigin::FinishSync,
            error,
            1,
        );
    }
}

#[test]
fn udp_policy_cancellation_is_recorded_at_begin() {
    let cancellation = CancellationToken::new();
    let network = PlatformNetwork::new(
        Arc::new(LifetimeBoundaryPolicy {
            cancellation: cancellation.clone(),
            expires_at: None,
        }),
        all_coverage(),
    );
    let error = network
        .create_bound_udp(
            PlatformNetworkPurpose::DnsClassicUdp,
            "127.0.0.1:0".parse().unwrap(),
            deadline(),
            &cancellation,
        )
        .unwrap_err();
    assert_eq!(error, PlatformNetworkError::Cancelled);
    assert_lifetime_failure_accounting(&network, FailureOrigin::Begin, error, 0);
}

#[test]
fn uncovered_purpose_fails_before_socket_creation_or_policy_callback() {
    let coverage = PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp);
    let policy = Arc::new(RecordingPolicy::new(PolicyBehavior::Allow));
    let network = PlatformNetwork::new(policy.clone(), coverage);
    assert_eq!(
        network.validate_coverage(&[
            PlatformNetworkPurpose::FreedomTcp,
            PlatformNetworkPurpose::RealityTcp,
        ]),
        Err(PlatformNetworkError::UnsupportedPurpose {
            purpose: PlatformNetworkPurpose::RealityTcp,
        })
    );
    assert_eq!(policy.calls.load(Ordering::Acquire), 0);
    assert_eq!(network.report(), PlatformNetworkReport::default());
}

#[test]
fn tcp_create_protect_bind_connect_is_exactly_once_and_redacted() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = listener.local_addr().unwrap();
    let policy = Arc::new(RecordingPolicy::new(PolicyBehavior::Allow));
    let network = PlatformNetwork::new(policy.clone(), all_coverage());
    let stream = network
        .connect_tcp(
            PlatformNetworkPurpose::FreedomTcp,
            target,
            None,
            deadline(),
            Duration::from_millis(10),
            &CancellationToken::new(),
        )
        .unwrap();
    let (accepted, _) = listener.accept().unwrap();
    drop(accepted);
    drop(stream);

    assert_eq!(policy.calls.load(Ordering::Acquire), 1);
    let observations = policy.observations.lock().unwrap();
    let (descriptor, local_before_bind, _) = observations[0];
    assert_eq!(descriptor.attempt_id(), 1);
    assert_eq!(descriptor.purpose(), PlatformNetworkPurpose::FreedomTcp);
    assert_eq!(descriptor.kind(), PlatformSocketKind::Tcp);
    assert_eq!(descriptor.family(), PlatformAddressFamily::Ipv4);
    if let Some(address) = local_before_bind {
        assert_eq!(address.port(), 0);
    }
    let report = network.report();
    assert_eq!(report.sockets_created(), 1);
    assert_eq!(report.policy_calls(), 1);
    assert_eq!(report.sockets_protected(), 1);
    assert_eq!(report.sockets_bound(), 1);
    assert_eq!(report.connects_started(), 1);
    assert_eq!(report.connects_completed(), 1);
    assert_eq!(report.failures(), 0);
    assert!(!format!("{network:?}").contains(&target.to_string()));
}

#[cfg(windows)]
#[allow(
    clippy::useless_conversion,
    reason = "RawSocket is u32 on 32-bit Windows (i686) and u64 on 64-bit Windows"
)]
fn raw_socket_to_u64(raw: std::os::windows::io::RawSocket) -> u64 {
    u64::from(raw)
}

#[cfg(windows)]
#[test]
fn synchronous_windows_tcp_returns_the_original_blocking_socket() {
    use std::io::{Read, Write};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = listener.local_addr().unwrap();
    let policy = Arc::new(RecordingPolicy::new(PolicyBehavior::Allow));
    let network = PlatformNetwork::new(policy.clone(), all_coverage());
    let attempt = network
        .begin_tcp_connect(
            PlatformNetworkPurpose::FreedomTcp,
            target,
            None,
            deadline(),
            &CancellationToken::new(),
        )
        .unwrap();
    let protected_socket = policy.observations.lock().unwrap()[0].2;
    assert_eq!(protected_socket, raw_socket_to_u64(attempt.socket.as_raw_socket()));
    let (mut accepted, client_address) = listener.accept().unwrap();
    accepted.write_all(b"server").unwrap();
    let mut stream = attempt
        .finish(
            deadline(),
            Duration::from_millis(1),
            &CancellationToken::new(),
        )
        .unwrap();

    assert_eq!(protected_socket, raw_socket_to_u64(stream.as_raw_socket()));
    assert_eq!(stream.peer_addr().unwrap(), target);
    assert_eq!(stream.local_addr().unwrap(), client_address);
    for _ in 0..64 {
        stream
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_millis(20)))
            .unwrap();
    }
    let mut server = [0_u8; 6];
    stream.read_exact(&mut server).unwrap();
    assert_eq!(&server, b"server");
    stream.write_all(b"client").unwrap();
    let mut client = [0_u8; 6];
    accepted.read_exact(&mut client).unwrap();
    assert_eq!(&client, b"client");

    assert_eq!(policy.calls.load(Ordering::Acquire), 1);
    let report = network.report();
    assert_eq!(report.sockets_created(), 1);
    assert_eq!(report.policy_calls(), 1);
    assert_eq!(report.sockets_protected(), 1);
    assert_eq!(report.sockets_bound(), 1);
    assert_eq!(report.connects_started(), 1);
    assert_eq!(report.connects_completed(), 1);
    assert_eq!(report.failures(), 0);
}

#[cfg(windows)]
#[test]
fn synchronous_windows_tcp_bounds_a_pending_non_listener_connect() {
    let non_listener = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
    non_listener
        .bind(&SockAddr::from(SocketAddr::from(([127, 0, 0, 1], 0))))
        .unwrap();
    let target = non_listener.local_addr().unwrap().as_socket().unwrap();
    let policy = Arc::new(RecordingPolicy::new(PolicyBehavior::Allow));
    let network = PlatformNetwork::new(policy.clone(), all_coverage());
    let started = Instant::now();

    let error = network
        .connect_tcp(
            PlatformNetworkPurpose::FreedomTcp,
            target,
            None,
            started + Duration::from_millis(25),
            Duration::from_millis(1),
            &CancellationToken::new(),
        )
        .unwrap_err();
    assert_eq!(error, PlatformNetworkError::DeadlineExceeded);
    assert!(started.elapsed() < Duration::from_secs(1));

    assert_eq!(policy.calls.load(Ordering::Acquire), 1);
    let report = network.report();
    assert_eq!(report.sockets_created(), 1);
    assert_eq!(report.policy_calls(), 1);
    assert_eq!(report.sockets_protected(), 1);
    assert_eq!(report.sockets_bound(), 1);
    assert_eq!(report.connects_started(), 1);
    assert_eq!(report.connects_completed(), 0);
    assert_eq!(report.failures(), 1);
    #[cfg(feature = "experimental-h1-async")]
    assert_eq!(
        network.experimental_failure_snapshot(),
        vec![("finish_sync", "deadline_exceeded", 1)]
    );
}

#[cfg(windows)]
#[test]
fn synchronous_windows_tcp_cancels_a_pending_non_listener_connect() {
    let non_listener = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
    non_listener
        .bind(&SockAddr::from(SocketAddr::from(([127, 0, 0, 1], 0))))
        .unwrap();
    let target = non_listener.local_addr().unwrap().as_socket().unwrap();
    let policy = Arc::new(RecordingPolicy::new(PolicyBehavior::Allow));
    let network = PlatformNetwork::new(policy.clone(), all_coverage());
    let cancellation = CancellationToken::new();
    let canceller = cancellation.clone();
    let cancel_thread = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(25));
        canceller.cancel();
    });
    let started = Instant::now();

    let error = network
        .connect_tcp(
            PlatformNetworkPurpose::FreedomTcp,
            target,
            None,
            started + Duration::from_secs(2),
            Duration::from_millis(1),
            &cancellation,
        )
        .unwrap_err();
    cancel_thread.join().unwrap();
    assert_eq!(error, PlatformNetworkError::Cancelled);
    assert!(started.elapsed() < Duration::from_secs(1));

    assert_eq!(policy.calls.load(Ordering::Acquire), 1);
    let report = network.report();
    assert_eq!(report.sockets_created(), 1);
    assert_eq!(report.policy_calls(), 1);
    assert_eq!(report.sockets_protected(), 1);
    assert_eq!(report.sockets_bound(), 1);
    assert_eq!(report.connects_started(), 1);
    assert_eq!(report.connects_completed(), 0);
    assert_eq!(report.failures(), 1);
    #[cfg(feature = "experimental-h1-async")]
    assert_eq!(
        network.experimental_failure_snapshot(),
        vec![("finish_sync", "cancelled", 1)]
    );
}

#[test]
fn tokio_tcp_uses_the_same_create_protect_bind_connect_boundary() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = listener.local_addr().unwrap();
    let policy = Arc::new(RecordingPolicy::new(PolicyBehavior::Allow));
    let network = PlatformNetwork::new(policy.clone(), all_coverage());
    let cancellation = CancellationToken::new();
    let (_cancel, cancellation_wake) = tokio::sync::watch::channel(false);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap();
    let stream = runtime
        .block_on(network.connect_tcp_tokio(
            PlatformNetworkPurpose::DnsTcp,
            target,
            None,
            deadline(),
            &cancellation,
            cancellation_wake,
        ))
        .unwrap();
    let (accepted, _) = listener.accept().unwrap();
    drop(accepted);
    drop(stream);

    assert_eq!(policy.calls.load(Ordering::Acquire), 1);
    if let Some(address) = policy.observations.lock().unwrap()[0].1 {
        assert_eq!(address.port(), 0);
    }
    let report = network.report();
    assert_eq!(report.sockets_created(), 1);
    assert_eq!(report.policy_calls(), 1);
    assert_eq!(report.sockets_bound(), 1);
    assert_eq!(report.connects_started(), 1);
    assert_eq!(report.connects_completed(), 1);
}

#[test]
fn policy_denial_or_panic_stops_before_bind_and_connect() {
    for behavior in [PolicyBehavior::Deny, PolicyBehavior::Panic] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = listener.local_addr().unwrap();
        let policy = Arc::new(RecordingPolicy::new(behavior));
        let network = PlatformNetwork::new(policy.clone(), all_coverage());
        let error = network
            .connect_tcp(
                PlatformNetworkPurpose::RealityTcp,
                target,
                None,
                deadline(),
                Duration::from_millis(10),
                &CancellationToken::new(),
            )
            .unwrap_err();
        assert!(matches!(
            error,
            PlatformNetworkError::PolicyDenied { .. } | PlatformNetworkError::PolicyPanicked
        ));
        assert!(!format!("{error}").contains("private policy panic payload"));
        assert_eq!(policy.calls.load(Ordering::Acquire), 1);
        let report = network.report();
        assert_eq!(report.sockets_created(), 1);
        assert_eq!(report.policy_calls(), 1);
        assert_eq!(report.sockets_protected(), 0);
        assert_eq!(report.sockets_bound(), 0);
        assert_eq!(report.connects_started(), 0);
        assert_eq!(report.failures(), 1);
        #[cfg(feature = "experimental-h1-async")]
        assert_eq!(
            network.experimental_failure_snapshot(),
            vec![("begin", failure_category(error), 1)]
        );
    }
}

#[test]
fn cancellation_and_deadline_stop_before_create() {
    let policy = Arc::new(RecordingPolicy::new(PolicyBehavior::Allow));
    let network = PlatformNetwork::new(policy.clone(), all_coverage());
    let cancellation = CancellationToken::new();
    cancellation.cancel();
    let target: SocketAddr = "127.0.0.1:9".parse().unwrap();
    assert!(matches!(
        network.connect_tcp(
            PlatformNetworkPurpose::FreedomTcp,
            target,
            None,
            deadline(),
            Duration::from_millis(10),
            &cancellation,
        ),
        Err(PlatformNetworkError::Cancelled)
    ));
    assert!(matches!(
        network.connect_tcp(
            PlatformNetworkPurpose::FreedomTcp,
            target,
            None,
            Instant::now()
                .checked_sub(Duration::from_millis(1))
                .unwrap(),
            Duration::from_millis(10),
            &CancellationToken::new(),
        ),
        Err(PlatformNetworkError::DeadlineExceeded)
    ));
    assert_eq!(network.report(), PlatformNetworkReport::default());
    assert_eq!(policy.calls.load(Ordering::Acquire), 0);
    #[cfg(feature = "experimental-h1-async")]
    assert_eq!(network.experimental_failure_snapshot(), Vec::new());
}

#[test]
fn udp_is_protected_once_before_bind_and_instances_are_isolated() {
    let first_policy = Arc::new(RecordingPolicy::new(PolicyBehavior::Allow));
    let second_policy = Arc::new(RecordingPolicy::new(PolicyBehavior::Allow));
    let first = PlatformNetwork::new(first_policy.clone(), all_coverage());
    let second = PlatformNetwork::new(second_policy.clone(), all_coverage());

    let first_socket = first
        .create_bound_udp(
            PlatformNetworkPurpose::DnsClassicUdp,
            "127.0.0.1:0".parse().unwrap(),
            deadline(),
            &CancellationToken::new(),
        )
        .unwrap();
    let second_socket = second
        .create_bound_udp(
            PlatformNetworkPurpose::DnsClassicUdp,
            "127.0.0.1:0".parse().unwrap(),
            deadline(),
            &CancellationToken::new(),
        )
        .unwrap();
    assert_ne!(
        first_socket.local_addr().unwrap(),
        second_socket.local_addr().unwrap()
    );
    assert_eq!(first_policy.calls.load(Ordering::Acquire), 1);
    assert_eq!(second_policy.calls.load(Ordering::Acquire), 1);
    assert_eq!(first.report().sockets_bound(), 1);
    assert_eq!(second.report().sockets_bound(), 1);
    assert_eq!(first.report().connects_started(), 0);
    assert_eq!(second.report().connects_started(), 0);
    assert_eq!(
        first_policy.observations.lock().unwrap()[0].0.attempt_id(),
        1
    );
    assert_eq!(
        second_policy.observations.lock().unwrap()[0].0.attempt_id(),
        1
    );
}

#[test]
fn sample_ip_prefix_csprng_preserves_prefix_bits() {
    let p24 = weneed_routing_core::IpPrefix::new("192.0.2.0".parse().unwrap(), 24).unwrap();
    let sampled_v4 = sample_ip_prefix_csprng(p24).unwrap();
    match sampled_v4 {
        IpAddr::V4(ip) => assert_eq!(&ip.octets()[..3], &[192, 0, 2]),
        IpAddr::V6(_) => panic!("expected IPv4"),
    }

    let p32 = weneed_routing_core::IpPrefix::new("192.0.2.9".parse().unwrap(), 32).unwrap();
    assert_eq!(sample_ip_prefix_csprng(p32).unwrap(), "192.0.2.9".parse::<IpAddr>().unwrap());

    let p64 = weneed_routing_core::IpPrefix::new("2001:db8:abcd::".parse().unwrap(), 64).unwrap();
    let sampled_v6 = sample_ip_prefix_csprng(p64).unwrap();
    match sampled_v6 {
        IpAddr::V6(ip) => assert_eq!(&ip.octets()[..8], &[0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd, 0, 0]),
        IpAddr::V4(_) => panic!("expected IPv6"),
    }

    let p128 = weneed_routing_core::IpPrefix::new("2001:db8::1".parse().unwrap(), 128).unwrap();
    assert_eq!(
        sample_ip_prefix_csprng(p128).unwrap(),
        "2001:db8::1".parse::<IpAddr>().unwrap()
    );
}

#[tokio::test]
async fn inbound_source_context_resolves_matching_family_and_client_freebind() {
    let dial_local = OutboundDialConfig {
        bind_source_mode: Some(weneed_config_adapter::NativeBindSourceMode::InboundLocal),
        ..OutboundDialConfig::default()
    };
    let net_local = PlatformNetwork::default().with_outbound_dial(dial_local);

    let dial_client = OutboundDialConfig {
        bind_source_mode: Some(weneed_config_adapter::NativeBindSourceMode::InboundClient),
        ..OutboundDialConfig::default()
    };
    let net_client = PlatformNetwork::default().with_outbound_dial(dial_client);

    let ctx = InboundSourceContext {
        client_peer_ip: Some("203.0.113.10".parse().unwrap()),
        inbound_local_ip: Some("198.51.100.20".parse().unwrap()),
    };
    with_inbound_source_context(ctx, async move {
        assert_eq!(
            net_local.resolve_outbound_bind_source(None, true),
            (Some("198.51.100.20".parse().unwrap()), false)
        );
        assert_eq!(net_local.resolve_outbound_bind_source(None, false), (None, false));

        assert_eq!(
            net_client.resolve_outbound_bind_source(None, true),
            (Some("203.0.113.10".parse().unwrap()), true)
        );
        assert_eq!(net_client.resolve_outbound_bind_source(None, false), (None, false));
    })
    .await;
}

#[test]
fn spec_l1949_route_options_override_only_on_direct_outbound() {
    use weneed_routing_core::{
        InclusiveRangeU64, TcpFragmentMode, TcpFragmentPlan, TlsSpoofMethod, TlsSpoofPlan,
        UdpNoisePlan,
    };

    let dial_cfg = OutboundDialConfig {
        tcp_fragment: Some(TcpFragmentPlan {
            enabled: true,
            mode: TcpFragmentMode::TlsSni {
                split_packet: false,
                split_record: true,
                ack_fallback_ms: 50,
            },
        }),
        tls_spoof: Some(TlsSpoofPlan {
            enabled: true,
            server_name: Some("dial.example.test".into()),
            method: TlsSpoofMethod::WrongSequence,
        }),
        udp_noise: Some(UdpNoisePlan {
            enabled: true,
            reset_secs: InclusiveRangeU64 { min: 10, max: 10 },
            packets: Box::new([]),
        }),
        ..OutboundDialConfig::default()
    };
    let net = PlatformNetwork::default().with_outbound_dial(dial_cfg);

    let route_frag = TcpFragmentPlan {
        enabled: true,
        mode: TcpFragmentMode::TcpSegment {
            packets: InclusiveRangeU64 { min: 1, max: 2 },
            length_sequence_bytes: Box::new([InclusiveRangeU64 { min: 4, max: 4 }]),
            interval_sequence_ms: Box::new([InclusiveRangeU64 { min: 0, max: 0 }]),
            max_splits: InclusiveRangeU64 { min: 0, max: 0 },
        },
    };
    let route_spoof = TlsSpoofPlan {
        enabled: true,
        server_name: Some("route.example.test".into()),
        method: TlsSpoofMethod::WrongChecksum,
    };
    let route_noise = UdpNoisePlan {
        enabled: true,
        reset_secs: InclusiveRangeU64 { min: 99, max: 99 },
        packets: Box::new([]),
    };

    let direct_anti = net
        .effective_tcp_anti_dpi(true, Some(&route_frag), Some(&route_spoof))
        .unwrap();
    assert!(direct_anti.is_direct);
    assert_eq!(direct_anti.fragment, Some(route_frag.clone()));
    assert_eq!(direct_anti.tls_spoof, Some(route_spoof.clone()));
    assert_eq!(
        net.effective_udp_noise(true, Some(&route_noise))
            .unwrap()
            .reset_secs,
        InclusiveRangeU64 { min: 99, max: 99 }
    );

    let proxy_anti = net
        .effective_tcp_anti_dpi(false, Some(&route_frag), Some(&route_spoof))
        .unwrap();
    assert!(!proxy_anti.is_direct);
    assert_ne!(proxy_anti.fragment, Some(route_frag));
    assert_eq!(
        proxy_anti
            .tls_spoof
            .as_ref()
            .and_then(|s| s.server_name.as_deref()),
        Some("dial.example.test")
    );
    assert_eq!(
        net.effective_udp_noise(false, Some(&route_noise))
            .unwrap()
            .reset_secs,
        InclusiveRangeU64 { min: 10, max: 10 }
    );
}

#[test]
fn dial_tcp_no_delay_false_is_preserved_for_sync_and_tokio_connects() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = listener.local_addr().unwrap();
    let cancellation = CancellationToken::new();

    // 1. Sync connect with tcp_no_delay = Some(false) must preserve TCP_NODELAY = false.
    let dial_false = OutboundDialConfig {
        tcp_no_delay: Some(false),
        ..OutboundDialConfig::default()
    };
    let net_false = PlatformNetwork::default().with_outbound_dial(dial_false);
    let sync_false = net_false
        .connect_tcp(
            PlatformNetworkPurpose::DnsTcp,
            target,
            None,
            deadline(),
            Duration::from_millis(5),
            &cancellation,
        )
        .unwrap();
    let (accepted_sync_false, _) = listener.accept().unwrap();
    assert!(
        !sync_false.nodelay().unwrap(),
        "sync connect_tcp must respect dial.tcpNoDelay = false"
    );
    drop(accepted_sync_false);
    drop(sync_false);

    // 2. Async tokio connect with tcp_no_delay = Some(false) must preserve TCP_NODELAY = false.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap();
    let (_tx1, wake1) = tokio::sync::watch::channel(false);
    let tokio_false = runtime
        .block_on(net_false.connect_tcp_tokio(
            PlatformNetworkPurpose::DnsTcp,
            target,
            None,
            deadline(),
            &cancellation,
            wake1,
        ))
        .unwrap();
    let (accepted_tokio_false, _) = listener.accept().unwrap();
    assert!(
        !tokio_false.nodelay().unwrap(),
        "connect_tcp_tokio must respect dial.tcpNoDelay = false"
    );
    drop(accepted_tokio_false);
    drop(tokio_false);

    // 3. Default (omitted tcp_no_delay) keeps TCP_NODELAY = true on both sync and async paths.
    let net_default = PlatformNetwork::default();
    let sync_default = net_default
        .connect_tcp(
            PlatformNetworkPurpose::DnsTcp,
            target,
            None,
            deadline(),
            Duration::from_millis(5),
            &cancellation,
        )
        .unwrap();
    let (accepted_sync_default, _) = listener.accept().unwrap();
    assert!(sync_default.nodelay().unwrap());
    drop(accepted_sync_default);
    drop(sync_default);

    let (_tx2, wake2) = tokio::sync::watch::channel(false);
    let tokio_default = runtime
        .block_on(net_default.connect_tcp_tokio(
            PlatformNetworkPurpose::DnsTcp,
            target,
            None,
            deadline(),
            &cancellation,
            wake2,
        ))
        .unwrap();
    let (accepted_tokio_default, _) = listener.accept().unwrap();
    assert!(tokio_default.nodelay().unwrap());
    drop(accepted_tokio_default);
    drop(tokio_default);
}

fn test_iface(
    indices: (u32, u32),
    name: &str,
    friendly: &str,
    is_tunnel: bool,
    kind: weneed_network_source::HostInterfaceKind,
    metric: u32,
    addrs: &[(&str, u8)],
) -> weneed_network_source::host_routes::HostInterfaceRouteInfo {
    use weneed_network_source::host_routes::{HostInterfaceRouteInfo, HostPrefixAddress};
    HostInterfaceRouteInfo {
        index: indices.0,
        ipv6_index: indices.1,
        name: name.to_owned(),
        friendly_name: Some(friendly.to_owned()),
        is_up: true,
        is_loopback: false,
        is_tunnel,
        kind,
        ipv4_metric: metric,
        ipv6_metric: metric,
        addresses: addrs
            .iter()
            .map(|(ip, prefix_len)| HostPrefixAddress {
                addr: ip.parse().unwrap(),
                prefix_len: *prefix_len,
            })
            .collect(),
    }
}

fn test_route(
    dst: &str,
    prefix_len: u8,
    iface_idx: u32,
    iface_name: &str,
    metric: u32,
) -> weneed_network_source::host_routes::HostRouteEntry {
    weneed_network_source::host_routes::HostRouteEntry {
        destination: dst.parse().unwrap(),
        prefix_len,
        interface_index: iface_idx,
        interface_name: Some(iface_name.to_owned()),
        metric,
        is_on_link: false,
        is_default: prefix_len == 0,
    }
}

fn synthetic_multi_nic_routing_snapshot() -> weneed_network_source::host_routes::HostRoutingSnapshot
{
    use weneed_network_source::HostInterfaceKind as K;
    weneed_network_source::host_routes::HostRoutingSnapshot {
        routes_define_on_link: [false; 2],
        interfaces: vec![
            test_iface((2, 2), "eth0", "Ethernet WAN", false, K::Ethernet, 10, &[("10.0.0.2", 24), ("2001:db8:10::2", 64), ("fe80::10", 64)]),
            test_iface((3, 7), "eth1", "Ethernet LAN", false, K::Ethernet, 50, &[("192.168.50.10", 24), ("2001:db8:50::10", 64), ("fe80::50", 64)]),
            test_iface((4, 12), "wlan0", "Wi-Fi", false, K::Wifi, 25, &[("10.20.0.5", 24), ("2001:db8:20::5", 64), ("fe80::20", 64)]),
            test_iface((9, 99), "tun0", "Wintun", true, K::Other, 1, &[("172.16.8.129", 25), ("fe80::99", 64)]),
            test_iface((10, 100), "eth_excl", "Excluded NIC", false, K::Ethernet, 1, &[("172.16.8.130", 25), ("fe80::100", 64)]),
        ],
        routes: vec![
            test_route("0.0.0.0", 0, 2, "eth0", 10),
            test_route("172.16.0.0", 16, 4, "wlan0", 20),
            test_route("172.16.8.0", 24, 3, "eth1", 50),
            test_route("172.16.8.128", 25, 9, "tun0", 1),
            test_route("172.16.8.128", 25, 10, "eth_excl", 1),
            test_route("::", 0, 2, "eth0", 10),
            test_route("2001:db8:cafe::", 48, 4, "wlan0", 25),
            test_route("2001:db8:cafe:1::", 64, 3, "eth1", 50),
        ],
    }
}

#[test]
fn network_selection_reserves_fallback_for_a_distinct_interface() {
    use weneed_network_source::host_routes::RouteSelectionPolicy;
    use weneed_routing_core::{HostNetworkType, NetworkSelectionPlan, NetworkSelectionStrategy};

    let snapshot = synthetic_multi_nic_routing_snapshot();
    let plan = NetworkSelectionPlan {
        strategy: NetworkSelectionStrategy::Fallback,
        types: Some(Box::new([HostNetworkType::Ethernet])),
        fallback_types: Some(Box::new([HostNetworkType::Ethernet, HostNetworkType::Wifi])),
        fallback_delay_ms: 300,
    };
    let excluded = [Box::from("eth_excl")];
    let policy = RouteSelectionPolicy {
        excluded_ifnames: &excluded,
        ..RouteSelectionPolicy::default()
    };
    let selection = super::resolve_network_selection_from_snapshot(
        &snapshot,
        Some("203.0.113.2".parse().expect("documentation address")),
        false,
        &plan,
        &policy,
        None,
    );
    let super::NetworkSelectionCandidates::Ordered {
        primary, fallback, ..
    } = selection
    else {
        panic!("expected a ranked list")
    };
    assert_eq!(primary.first().map(AsRef::as_ref), Some("eth0"));
    assert!(
        fallback.iter().all(|name| !primary.contains(name)),
        "{fallback:?}"
    );
    assert_eq!(fallback.len(), 1);
    assert_eq!(fallback[0].as_ref(), "wlan0");
}

#[test]
fn fine_grained_route_selection_prefers_on_link_and_static_lpm_while_skipping_tun_and_excluded() {
    use weneed_network_source::host_routes::{
        RouteMatchKind, RouteSelectionOutcome, RouteSelectionPolicy, select_host_route_for_ip,
    };
    use weneed_routing_core::{HostNetworkType, NetworkSelectionPlan, NetworkSelectionStrategy};

    let snapshot = synthetic_multi_nic_routing_snapshot();
    let excluded = [Box::from("eth_excl")];
    let policy = RouteSelectionPolicy {
        excluded_ifnames: &excluded,
        ..RouteSelectionPolicy::default()
    };

    // 1. Direct on-link subnet hits non-default `eth1`; unmatched public IP hits default `eth0`.
    assert_eq!(
        select_host_route_for_ip(&snapshot, Some("192.168.50.99".parse().unwrap()), false, &policy),
        RouteSelectionOutcome::Selected {
            interface_name: "eth1".to_owned(),
            interface_index: 3,
            ipv6_index: 7,
            match_kind: RouteMatchKind::OnLinkPrefix,
            prefix_len: 24,
            metric: 50,
        }
    );
    assert_eq!(
        select_host_route_for_ip(&snapshot, Some("8.8.8.8".parse().unwrap()), false, &policy),
        RouteSelectionOutcome::Selected {
            interface_name: "eth0".to_owned(),
            interface_index: 2,
            ipv6_index: 2,
            match_kind: RouteMatchKind::DefaultRoute,
            prefix_len: 0,
            metric: 10,
        }
    );

    // 2. Static LPM (/24 eth1 beats /16 wlan0 and /0 eth0; skips /25 tun0 and /25 eth_excl).
    assert_eq!(
        select_host_route_for_ip(&snapshot, Some("172.16.8.200".parse().unwrap()), false, &policy),
        RouteSelectionOutcome::Selected {
            interface_name: "eth1".to_owned(),
            interface_index: 3,
            ipv6_index: 7,
            match_kind: RouteMatchKind::StaticRoute,
            prefix_len: 24,
            metric: 50,
        }
    );
    assert_eq!(
        select_host_route_for_ip(&snapshot, Some("172.16.9.5".parse().unwrap()), false, &policy),
        RouteSelectionOutcome::Selected {
            interface_name: "wlan0".to_owned(),
            interface_index: 4,
            ipv6_index: 12,
            match_kind: RouteMatchKind::StaticRoute,
            prefix_len: 16,
            metric: 20,
        }
    );
    // 3. IPv6 static LPM (/64 eth1 beats /48 wlan0 and ::/0 eth0).
    assert_eq!(
        select_host_route_for_ip(&snapshot, Some("2001:db8:cafe:1::9".parse().unwrap()), true, &policy),
        RouteSelectionOutcome::Selected {
            interface_name: "eth1".to_owned(),
            interface_index: 3,
            ipv6_index: 7,
            match_kind: RouteMatchKind::StaticRoute,
            prefix_len: 64,
            metric: 50,
        }
    );
    // 4. networkSelection ranks on-link eth1 ahead of default eth0 and fails closed on missing kind.
    let eth_plan = NetworkSelectionPlan {
        strategy: NetworkSelectionStrategy::Default,
        types: Some(Box::new([HostNetworkType::Ethernet])),
        fallback_types: None,
        fallback_delay_ms: 300,
    };
    let on_link_ns = super::resolve_network_selection_from_snapshot(
        &snapshot,
        Some("192.168.50.99".parse().unwrap()),
        false,
        &eth_plan,
        &policy,
        None,
    );
    assert_eq!(on_link_ns.single_best_interface(), Some("eth1"));
    let cell_plan = NetworkSelectionPlan {
        types: Some(Box::new([HostNetworkType::Cellular])),
        ..eth_plan
    };
    assert_eq!(
        super::resolve_network_selection_from_snapshot(
            &snapshot,
            Some("8.8.8.8".parse().unwrap()),
            false,
            &cell_plan,
            &policy,
            None,
        ),
        super::NetworkSelectionCandidates::NoMatchingInterface
    );
}

#[test]
fn ipv6_link_local_zone_auto_populates_from_unique_selection_or_explicit_iface() {
    use std::net::{Ipv6Addr, SocketAddrV6};
    use weneed_network_source::host_routes::{HostRoutingSnapshot, RouteSelectionPolicy};
    use weneed_routing_core::{HostNetworkType, NetworkSelectionPlan, NetworkSelectionStrategy};

    let full_snapshot = synthetic_multi_nic_routing_snapshot();
    let excluded = [Box::from("eth_excl")];
    let base_policy = RouteSelectionPolicy {
        excluded_ifnames: &excluded,
        ..RouteSelectionPolicy::default()
    };
    let ll_unzoned = SocketAddrV6::new("fe80::42".parse::<Ipv6Addr>().unwrap(), 443, 0, 0);

    let single_snapshot = HostRoutingSnapshot {
        routes_define_on_link: [false; 2],
        interfaces: vec![full_snapshot.interfaces[1].clone()],
        routes: Vec::new(),
    };
    let (resolved_unique, iface_unique) = super::resolve_link_local_socket_addr_from_snapshot(
        &single_snapshot,
        ll_unzoned,
        None,
        &base_policy,
        None,
    )
    .expect("unique active link-local NIC must auto-populate scope_id");
    assert_eq!((resolved_unique.scope_id(), iface_unique.as_str()), (7, "eth1"));

    let wifi_plan = NetworkSelectionPlan {
        strategy: NetworkSelectionStrategy::Default,
        types: Some(Box::new([HostNetworkType::Wifi])),
        fallback_types: None,
        fallback_delay_ms: 300,
    };
    let (resolved_wifi, iface_wifi) = super::resolve_link_local_socket_addr_from_snapshot(
        &full_snapshot,
        ll_unzoned,
        Some(&wifi_plan),
        &base_policy,
        None,
    )
    .expect("networkSelection Wifi must populate wlan0 scope_id");
    assert_eq!((resolved_wifi.scope_id(), iface_wifi.as_str()), (12, "wlan0"));

    let explicit_eth1 = RouteSelectionPolicy {
        explicit_bind_interface: Some("eth1"),
        ..base_policy
    };
    let (resolved_explicit, iface_explicit) = super::resolve_link_local_socket_addr_from_snapshot(
        &full_snapshot,
        ll_unzoned,
        None,
        &explicit_eth1,
        None,
    )
    .expect("explicit bindInterface must populate eth1 scope_id");
    assert_eq!((resolved_explicit.scope_id(), iface_explicit.as_str()), (7, "eth1"));

    let ll_wifi = SocketAddrV6::new("fe80::42".parse::<Ipv6Addr>().unwrap(), 443, 0, 12);
    let (resolved_zoned, iface_zoned) = super::resolve_link_local_socket_addr_from_snapshot(
        &full_snapshot,
        ll_wifi,
        None,
        &base_policy,
        None,
    )
    .expect("valid explicit scope_id must succeed");
    assert_eq!((resolved_zoned.scope_id(), iface_zoned.as_str()), (12, "wlan0"));
}

#[test]
fn ipv6_link_local_zone_rejects_wrong_unknown_tunnel_and_excluded_scope_fail_closed() {
    use std::net::{Ipv6Addr, SocketAddrV6};
    use weneed_network_source::host_routes::RouteSelectionPolicy;

    let full_snapshot = synthetic_multi_nic_routing_snapshot();
    let excluded = [Box::from("eth_excl")];
    let base_policy = RouteSelectionPolicy {
        excluded_ifnames: &excluded,
        ..RouteSelectionPolicy::default()
    };
    let v6_ip = "fe80::42".parse::<Ipv6Addr>().unwrap();

    for bad_scope in [999_u32, 99, 100] {
        let addr = SocketAddrV6::new(v6_ip, 443, 0, bad_scope);
        let err = super::resolve_link_local_socket_addr_from_snapshot(
            &full_snapshot,
            addr,
            None,
            &base_policy,
            None,
        )
        .expect_err("unknown/tunnel/excluded scope_id must fail closed");
        assert_eq!(err.kind(), std::io::ErrorKind::AddrNotAvailable);
    }

    let explicit_eth1 = RouteSelectionPolicy {
        explicit_bind_interface: Some("eth1"),
        ..base_policy
    };
    let err_mismatch = super::resolve_link_local_socket_addr_from_snapshot(
        &full_snapshot,
        SocketAddrV6::new(v6_ip, 443, 0, 12),
        None,
        &explicit_eth1,
        None,
    )
    .expect_err("mismatched scope_id and bindInterface must fail closed");
    assert_eq!(err_mismatch.kind(), std::io::ErrorKind::AddrNotAvailable);
    assert!(err_mismatch.to_string().contains("conflicts with explicit bindInterface"));

    let bad_live_target = SocketAddr::V6(SocketAddrV6::new(v6_ip, 443, 0, 999_999));
    let live_err = PlatformNetwork::default()
        .connect_tcp(
            PlatformNetworkPurpose::FreedomTcp,
            bad_live_target,
            None,
            deadline(),
            Duration::from_millis(5),
            &CancellationToken::new(),
        )
        .expect_err("live connect_tcp must reject unknown IPv6 link-local scope_id fail-closed");
    assert_eq!(
        live_err,
        PlatformNetworkError::Bind {
            kind: PlatformIoErrorKind::AddressNotAvailable,
        }
    );
}

#[test]
fn d5b_tcp_spoof_bind_context_propagates_netns_and_dynamic_egress_interface() {
    use weneed_routing_core::{
        HostNetworkType, NetworkSelectionPlan, NetworkSelectionStrategy, TlsSpoofMethod,
        TlsSpoofPlan,
    };

    let snapshot = synthetic_multi_nic_routing_snapshot();
    let base_cfg = OutboundDialConfig {
        auto_detect_interface: true,
        excluded_ifnames: Arc::from([Box::from("eth_excl")]),
        routing_mark: 0x1234,
        routing_table: Some(100),
        netns: Some(Box::from("vpn-ns")),
        tls_spoof: Some(TlsSpoofPlan {
            enabled: true,
            server_name: Some(Box::from("decoy.example.test")),
            method: TlsSpoofMethod::WrongSequence,
        }),
        ..OutboundDialConfig::default()
    };

    // 1. autoDetectInterface + on-link target resolves eth1 AND preserves netns + mark + table.
    let ctx_on_link = super::build_tcp_spoof_bind_context_from_snapshot(
        &snapshot,
        Some(&base_cfg),
        None,
        base_cfg.routing_mark,
        base_cfg.netns.clone(),
        Some("192.168.50.99:443".parse().unwrap()),
        None,
    );
    assert_eq!(ctx_on_link.bind_interface.as_deref(), Some("eth1"));
    assert_eq!(ctx_on_link.netns.as_deref(), Some("vpn-ns"));
    assert_eq!(ctx_on_link.routing_mark, 0x1234);
    assert_eq!(ctx_on_link.routing_table, Some(100));

    // 2. autoDetectInterface + static LPM target resolves eth1 (skipping tun0 & eth_excl).
    let ctx_lpm = super::build_tcp_spoof_bind_context_from_snapshot(
        &snapshot,
        Some(&base_cfg),
        None,
        base_cfg.routing_mark,
        base_cfg.netns.clone(),
        Some("172.16.8.200:443".parse().unwrap()),
        None,
    );
    assert_eq!(ctx_lpm.bind_interface.as_deref(), Some("eth1"));
    assert_eq!(ctx_lpm.netns.as_deref(), Some("vpn-ns"));

    // 3. networkSelection override chooses wlan0 and preserves netns.
    let wifi_plan = NetworkSelectionPlan {
        strategy: NetworkSelectionStrategy::Default,
        types: Some(Box::new([HostNetworkType::Wifi])),
        fallback_types: None,
        fallback_delay_ms: 300,
    };
    let ctx_ns = super::build_tcp_spoof_bind_context_from_snapshot(
        &snapshot,
        Some(&base_cfg),
        None,
        base_cfg.routing_mark,
        base_cfg.netns.clone(),
        Some("8.8.8.8:443".parse().unwrap()),
        Some(&wifi_plan),
    );
    assert_eq!(ctx_ns.bind_interface.as_deref(), Some("wlan0"));
    assert_eq!(ctx_ns.netns.as_deref(), Some("vpn-ns"));

    // 4. Explicit bindInterface takes priority over autoDetectInterface & networkSelection while preserving netns.
    let ctx_explicit = super::build_tcp_spoof_bind_context_from_snapshot(
        &snapshot,
        Some(&base_cfg),
        Some("eth_override"),
        base_cfg.routing_mark,
        base_cfg.netns.clone(),
        Some("8.8.8.8:443".parse().unwrap()),
        Some(&wifi_plan),
    );
    assert_eq!(ctx_explicit.bind_interface.as_deref(), Some("eth_override"));
    assert_eq!(ctx_explicit.netns.as_deref(), Some("vpn-ns"));

    // 5. PlatformNetwork::with_interface_override + effective_tcp_anti_dpi_for_target propagates both.
    let net = PlatformNetwork::default()
        .with_outbound_dial(base_cfg)
        .with_interface_override("dyn-eth0");
    let anti = net
        .effective_tcp_anti_dpi_for_target(
            true,
            None,
            None,
            Some("198.51.100.1:443".parse().unwrap()),
            None,
        )
        .expect("tls_spoof must produce AntiDpiTcpConfig");
    assert_eq!(anti.spoof_bind.bind_interface.as_deref(), Some("dyn-eth0"));
    assert_eq!(anti.spoof_bind.netns.as_deref(), Some("vpn-ns"));
    assert_eq!(anti.spoof_bind.routing_mark, 0x1234);
    assert_eq!(anti.spoof_bind.routing_table, Some(100));
}

#[test]
fn d5b_anti_dpi_wrap_preserves_per_socket_dynamic_egress_and_netns_across_concurrent_sockets() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use weneed_routing_core::{TlsSpoofMethod, TlsSpoofPlan};

    let make_anti_cfg = |mark: u32, netns: &str| crate::anti_dpi::AntiDpiTcpConfig {
        fragment: None,
        tls_spoof: Some(TlsSpoofPlan {
            enabled: true,
            server_name: Some(Box::from("decoy.example.test")),
            method: TlsSpoofMethod::WrongSequence,
        }),
        is_direct: false,
        spoof_bind: crate::anti_dpi::TcpSpoofBindContext {
            bind_interface: None,
            routing_mark: mark,
            routing_table: None,
            netns: Some(Box::from(netns)),
        },
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap();
    runtime.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.unwrap();
            let (mut s2, _) = listener.accept().await.unwrap();
            let (mut b1, mut b2) = (Vec::new(), Vec::new());
            let _ = s1.read_to_end(&mut b1).await;
            let _ = s2.read_to_end(&mut b2).await;
            (b1, b2)
        });

        let sock1 = tokio::net::TcpStream::connect(target).await.unwrap();
        let sock2 = tokio::net::TcpStream::connect(target).await.unwrap();
        crate::anti_dpi::tcp_fragment::record_connected_tcp_egress(
            sock1.local_addr().unwrap(),
            sock1.peer_addr().unwrap(),
            crate::anti_dpi::tcp_fragment::ConnectedTcpEgressRecord {
                bind_interface: Some(Box::from("wlan0")),
                netns_name: Some(Box::from("ns-wifi")),
                #[cfg(target_os = "linux")]
                netns_handle: None,
            },
        );
        crate::anti_dpi::tcp_fragment::record_connected_tcp_egress(
            sock2.local_addr().unwrap(),
            sock2.peer_addr().unwrap(),
            crate::anti_dpi::tcp_fragment::ConnectedTcpEgressRecord {
                bind_interface: Some(Box::from("eth1")),
                netns_name: Some(Box::from("/nonexistent/weneed_spoof_ns")),
                #[cfg(target_os = "linux")]
                netns_handle: None,
            },
        );

        let mut wrapped1 =
            crate::anti_dpi::MaybeAntiDpiTcpStream::wrap(sock1, Some(make_anti_cfg(9, "fallback-ns")));
        let mut wrapped2 = crate::anti_dpi::MaybeAntiDpiTcpStream::wrap(
            sock2,
            Some(make_anti_cfg(11, "/nonexistent/weneed_spoof_ns")),
        );

        let ctx1 = wrapped1.spoof_bind_context().expect("wrapped1 anti-dpi");
        assert_eq!(ctx1.bind_interface.as_deref(), Some("wlan0"));
        assert_eq!(ctx1.netns.as_deref(), Some("ns-wifi"));
        assert_eq!(ctx1.routing_mark, 9);

        let ctx2 = wrapped2.spoof_bind_context().expect("wrapped2 anti-dpi");
        assert_eq!(ctx2.bind_interface.as_deref(), Some("eth1"));
        assert_eq!(ctx2.netns.as_deref(), Some("/nonexistent/weneed_spoof_ns"));
        assert_eq!(ctx2.routing_mark, 11);

        let hello = crate::anti_dpi::tls_spoof::build_decoy_client_hello("real.example.test");
        let _err1 = wrapped1
            .write_all(&hello)
            .await
            .expect_err("tlsSpoof must fail closed without leaking ClientHello");
        let err2 = wrapped2
            .write_all(&hello)
            .await
            .expect_err("tlsSpoof with nonexistent netns must fail closed");
        #[cfg(target_os = "linux")]
        assert_eq!(err2.kind(), std::io::ErrorKind::NotFound);
        #[cfg(not(target_os = "linux"))]
        let _ = err2;

        drop(wrapped1);
        drop(wrapped2);
        let (leaked1, leaked2) = accept_task.await.unwrap();
        assert_eq!(leaked1, [] as [u8; 0]);
        assert_eq!(leaked2, [] as [u8; 0]);
    });
}

#[test]
fn ipv6_link_local_udp_bind_resolves_source_scope_id() {
    use weneed_network_source::host_routes::{HostRoutingSnapshot, RouteSelectionPolicy};
    use weneed_routing_core::{HostNetworkType, NetworkSelectionPlan, NetworkSelectionStrategy};

    let full_snapshot = synthetic_multi_nic_routing_snapshot();
    let excluded = [Box::from("eth_excl")];
    let policy = RouteSelectionPolicy {
        excluded_ifnames: &excluded,
        ..RouteSelectionPolicy::default()
    };

    let wifi_plan = NetworkSelectionPlan {
        strategy: NetworkSelectionStrategy::Default,
        types: Some(Box::new([HostNetworkType::Wifi])),
        fallback_types: None,
        fallback_delay_ms: 300,
    };
    let resolved_wifi = super::resolve_udp_client_bind_from_snapshot(
        &full_snapshot,
        Some(&wifi_plan),
        None,
        Some("fe80::99".parse().unwrap()),
        true,
        false,
        &policy,
        None,
    )
    .expect("Wifi link-local bind must succeed");
    assert_eq!(resolved_wifi.bind_interface.as_deref(), Some("wlan0"));
    assert_eq!(resolved_wifi.source_ip, Some("fe80::20".parse().unwrap()));
    assert_eq!(resolved_wifi.source_scope_id, Some(12));

    let single_snapshot = HostRoutingSnapshot {
        routes_define_on_link: [false; 2],
        interfaces: vec![full_snapshot.interfaces[1].clone()],
        routes: Vec::new(),
    };
    let resolved_single = super::resolve_udp_client_bind_from_snapshot(
        &single_snapshot,
        None,
        None,
        Some("fe80::99".parse().unwrap()),
        true,
        false,
        &policy,
        None,
    )
    .expect("unique link-local NIC bind must succeed");
    assert_eq!(resolved_single.bind_interface.as_deref(), Some("eth1"));
    assert_eq!(resolved_single.source_ip, Some("fe80::50".parse().unwrap()));
    assert_eq!(resolved_single.source_scope_id, Some(7));

    let resolved_global = super::resolve_udp_client_bind_from_snapshot(
        &full_snapshot,
        Some(&wifi_plan),
        None,
        Some("2001:db8:20::99".parse().unwrap()),
        true,
        false,
        &policy,
        None,
    )
    .expect("global IPv6 bind must succeed");
    assert_eq!(resolved_global.source_scope_id, None);
}

#[test]
fn ipv6_link_local_live_udp_bind_preserves_and_autocompletes_scope_id() {
    use std::net::SocketAddrV6;

    let Ok(live) = weneed_network_source::host_routes::query_host_routing_snapshot() else {
        return;
    };
    let Some((ll_v6, scope_id)) = live.interfaces.iter().find_map(|iface| {
        if !iface.is_up || iface.is_loopback || iface.is_tunnel || iface.ipv6_index == 0 {
            return None;
        }
        let ll = iface.addresses.iter().find_map(|a| match a.addr {
            IpAddr::V6(v6) if v6.is_unicast_link_local() => Some(v6),
            _ => None,
        })?;
        Some((ll, iface.ipv6_index))
    }) else {
        return;
    };

    let net = PlatformNetwork::default();
    for initial_scope in [scope_id, 0] {
        let bind_addr = SocketAddr::V6(SocketAddrV6::new(ll_v6, 0, 0, initial_scope));
        let (udp, _) = net
            .create_bound_udp_with_options(
                PlatformNetworkPurpose::FreedomUdp,
                bind_addr,
                Some(true),
                false,
                None,
                None,
                deadline(),
                &CancellationToken::new(),
            )
            .expect("binding real host IPv6 link-local address must succeed");
        match udp.local_addr().expect("local_addr") {
            SocketAddr::V6(actual) => {
                assert_eq!(*actual.ip(), ll_v6);
                assert_eq!(actual.scope_id(), scope_id);
            }
            SocketAddr::V4(v4) => panic!("expected IPv6 link-local socket, got {v4}"),
        }
    }
}
