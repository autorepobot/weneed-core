// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::{
    PlatformNetworkCoverage, PlatformPolicyError, PlatformSocketDescriptor,
    PlatformSocketPolicy, PlatformSocketRef,
};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use weneed_routing_core::{DomainName, Resolver};

#[cfg(all(windows, feature = "experimental-vless-raw-async"))]
#[tokio::test]
async fn reality_tokio_pending_dial_uses_absolute_deadline_and_cancellation() {
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    use std::future::Future;
    use std::task::Poll;

    for cancel in [false, true] {
        // The existing Windows platform tests use this bound, non-listening
        // loopback socket to observe a real connect wait without public IPs.
        let non_listener =
            Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        non_listener
            .bind(&SockAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))))
            .unwrap();
        let target = non_listener.local_addr().unwrap().as_socket().unwrap();
        let platform = PlatformNetwork::new(
            Arc::new(crate::AllowAllSocketPolicy),
            PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp),
        );
        let network = ServerNetwork::new(
            ServerResolutionBackend::legacy(Arc::new(NeverResolve)),
            platform.clone(),
            Duration::from_secs(5),
            Duration::from_millis(5),
        );
        let cancellation = CancellationToken::new();
        let started = Instant::now();
        let deadline = started
            + if cancel {
                Duration::from_secs(2)
            } else {
                Duration::from_millis(300)
            };
        // Spend part of the supplied absolute budget before entering the
        // connector; its five-second application budget cannot replace it.
        if !cancel {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let mut connecting =
            Box::pin(network.connect_reality_tokio(target, deadline, &cancellation));
        std::future::poll_fn(|cx| {
            assert!(
                connecting.as_mut().poll(cx).is_pending(),
                "actual loopback connect must wait"
            );
            Poll::Ready(())
        })
        .await;
        assert_eq!(platform.report().connects_started(), 1);
        assert_eq!(platform.report().connects_completed(), 0);
        if cancel {
            cancellation.cancel();
        }
        let error = connecting.await.unwrap_err();
        if cancel {
            assert_eq!(error.kind(), io::ErrorKind::Interrupted);
            assert!(matches!(
                error.get_ref().and_then(
                    |e| e.downcast_ref::<weneed_reality_server_runtime::DeadlineError>()
                ),
                Some(weneed_reality_server_runtime::DeadlineError::Cancelled {
                    phase: weneed_reality_server_runtime::FlightPhase::TargetDial
                })
            ));
        } else {
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert!(Instant::now() >= deadline);
        }
        assert!(started.elapsed() < Duration::from_secs(1));
        let report = platform.report();
        assert_eq!(
            (
                report.sockets_created(),
                report.policy_calls(),
                report.sockets_protected(),
                report.sockets_bound(),
                report.connects_started(),
                report.connects_completed(),
                report.failures()
            ),
            (1, 1, 1, 1, 1, 0, 1)
        );
        drop(non_listener);
        // A healthy follow-up reuses the same network and runtime owners.
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let fresh = CancellationToken::new();
        let (outbound, inbound) = tokio::join!(
            network.connect_reality_tokio(
                listener.local_addr().unwrap(),
                Instant::now() + Duration::from_secs(1),
                &fresh
            ),
            listener.accept()
        );
        drop(outbound.unwrap());
        drop(inbound.unwrap());
        assert_eq!(platform.report().connects_started(), 2);
        assert_eq!(platform.report().connects_completed(), 1);
        assert_eq!(platform.report().failures(), 1);
    }
}

struct NeverResolve;
impl Resolver for NeverResolve {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("literal target must not use DNS")
    }
}

struct DenyPolicy {
    calls: AtomicUsize,
    purposes: Mutex<Vec<PlatformNetworkPurpose>>,
}
impl PlatformSocketPolicy for DenyPolicy {
    fn protect(
        &self,
        descriptor: PlatformSocketDescriptor,
        socket: PlatformSocketRef<'_>,
    ) -> Result<(), PlatformPolicyError> {
        match socket.local_addr() {
            Ok(Some(local)) => assert_eq!(local.port(), 0),
            Ok(None) => {}
            Err(error) if cfg!(windows) && error.raw_os_error() == Some(10022) => {}
            Err(error) => panic!("unexpected unbound socket inspection failure: {error}"),
        }
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.purposes.lock().unwrap().push(descriptor.purpose());
        Err(PlatformPolicyError::Denied)
    }
}

fn fixture() -> (ServerNetwork, PlatformNetwork, Arc<DenyPolicy>) {
    let policy = Arc::new(DenyPolicy {
        calls: AtomicUsize::new(0),
        purposes: Mutex::new(Vec::new()),
    });
    let platform = PlatformNetwork::new(
        Arc::clone(&policy),
        PlatformNetworkCoverage::none()
            .with(PlatformNetworkPurpose::FreedomTcp)
            .with(PlatformNetworkPurpose::RealityTcp),
    );
    let network = ServerNetwork::new(
        ServerResolutionBackend::legacy(Arc::new(NeverResolve)),
        platform.clone(),
        Duration::from_secs(1),
        Duration::from_millis(10),
    );
    (network, platform, policy)
}

#[test]
fn prepare_and_pre_cancelled_scope_have_zero_platform_effects() {
    let (network, platform, policy) = fixture();
    let cancellation = CancellationToken::new();
    cancellation.cancel();
    assert!(network.begin(&cancellation).is_err());
    assert_eq!(policy.calls.load(Ordering::SeqCst), 0);
    assert_eq!(platform.report().sockets_created(), 0);
    assert_eq!(platform.report().connects_started(), 0);
}

#[test]
fn observation_denial_is_before_bind_or_connect() {
    let (network, platform, policy) = fixture();
    let result = network.reality_connector().connect(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 9)),
        Instant::now() + Duration::from_secs(1),
        Duration::from_millis(10),
        &CancellationToken::new(),
    );
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(policy.calls.load(Ordering::SeqCst), 1);
    let report = platform.report();
    assert_eq!(report.sockets_created(), 1);
    assert_eq!(report.policy_calls(), 1);
    assert_eq!(report.sockets_protected(), 0);
    assert_eq!(report.sockets_bound(), 0);
    assert_eq!(report.connects_started(), 0);
    assert_eq!(report.connects_completed(), 0);
    assert_eq!(report.failures(), 1);
    assert_eq!(
        *policy.purposes.lock().unwrap(),
        vec![PlatformNetworkPurpose::RealityTcp]
    );
}

#[test]
fn freedom_policy_denial_never_binds_or_connects() {
    let (network, platform, policy) = fixture();
    let context = network.begin(&CancellationToken::new()).unwrap();
    let target = Destination::new(Network::Tcp, Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), 9);
    assert!(
        network
            .dialer(&context, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)))
            .dial(&target)
            .is_err()
    );
    let report = platform.report();
    assert_eq!(report.sockets_created(), 1);
    assert_eq!(report.policy_calls(), 1);
    assert_eq!(report.sockets_bound(), 0);
    assert_eq!(report.connects_started(), 0);
    assert_eq!(report.connects_completed(), 0);
    assert_eq!(report.failures(), 1);
    assert_eq!(
        *policy.purposes.lock().unwrap(),
        vec![PlatformNetworkPurpose::FreedomTcp]
    );
}

#[test]
fn custom_platform_legacy_domain_refuses_before_any_system_lookup() {
    let (network, platform, policy) = fixture();
    let context = network.begin(&CancellationToken::new()).unwrap();
    let target = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("protected.example").unwrap()),
        443,
    );
    let error = network.dialer(&context, None).dial(&target).unwrap_err();
    assert!(error.to_string().contains("requires configured DNS"));
    assert_eq!(policy.calls.load(Ordering::SeqCst), 0);
    assert_eq!(platform.report().sockets_created(), 0);
}

#[test]
fn freedom_source_family_rejection_precedes_socket_creation() {
    let (network, platform, policy) = fixture();
    let context = network.begin(&CancellationToken::new()).unwrap();
    let target = Destination::new(Network::Tcp, Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), 9);
    assert!(
        network
            .dialer(&context, Some(IpAddr::V6(Ipv6Addr::LOCALHOST)))
            .dial(&target)
            .is_err()
    );
    assert_eq!(policy.calls.load(Ordering::SeqCst), 0);
    assert_eq!(platform.report().sockets_created(), 0);
    assert_eq!(platform.report().connects_started(), 0);
}

#[test]
fn expired_or_cancelled_session_cannot_begin_a_late_connect() {
    let (network, platform, policy) = fixture();
    let cancellation = CancellationToken::new();
    let mut context = network.begin(&cancellation).unwrap();
    let target = Destination::new(Network::Tcp, Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), 9);
    context.deadline = Instant::now();
    assert!(network.dialer(&context, None).dial(&target).is_err());
    context.deadline = Instant::now() + Duration::from_secs(1);
    cancellation.cancel();
    assert!(network.dialer(&context, None).dial(&target).is_err());
    assert_eq!(policy.calls.load(Ordering::SeqCst), 0);
    assert_eq!(platform.report().sockets_created(), 0);
    assert_eq!(platform.report().connects_started(), 0);
}

#[test]
fn typed_cancellation_does_not_mask_other_errors_or_match_error_text() {
    let cancellation = CancellationToken::new();
    let context = ServerOperationContext {
        deadline: Instant::now() + Duration::from_secs(1),
        cancellation: cancellation.clone(),
    };
    cancellation.cancel();
    assert!(context.check().unwrap_err().is_cancelled());
    assert!(map_server_resolution_error(ResolveError::Cancelled).is_cancelled());
    assert!(map_server_platform_error(PlatformNetworkError::Cancelled).is_cancelled());

    // These errors may have occurred before the token was cancelled. The
    // mapping is based only on that original result, never the later token.
    assert!(
        !map_server_resolution_error(ResolveError::failed("cancelled by a remote host"))
            .is_cancelled()
    );
    assert!(!map_server_resolution_error(ResolveError::EmptyResponse).is_cancelled());
    assert!(!map_server_platform_error(PlatformNetworkError::DeadlineExceeded).is_cancelled());
    assert!(
        !map_server_platform_error(PlatformNetworkError::PolicyDenied {
            reason: PlatformPolicyError::Denied,
        })
        .is_cancelled()
    );
    let expired = ServerOperationContext {
        deadline: Instant::now(),
        cancellation: CancellationToken::new(),
    };
    assert!(!expired.check().unwrap_err().is_cancelled());
}
