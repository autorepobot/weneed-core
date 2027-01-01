// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use weneed_routing_core::ResolveError;

struct Answers {
    calls: AtomicUsize,
    addresses: Vec<IpAddr>,
}

impl Resolver for Answers {
    fn lookup(
        &self,
        _domain: &DomainName,
        _query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Err(ResolveError::failed("unexpected default resolver"))
    }

    fn lookup_named(
        &self,
        id: DnsResolverId,
        _domain: &DomainName,
        _query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        assert_eq!(id, DnsResolverId::from_index(0));
        self.calls.fetch_add(1, Ordering::Relaxed);
        if self.addresses.is_empty() {
            Err(ResolveError::EmptyResponse)
        } else {
            Ok(self.addresses.clone())
        }
    }
}

fn with_resolver(addresses: Vec<IpAddr>) -> (PreparedNtpSync, Arc<Answers>) {
    let resolver = Arc::new(Answers {
        calls: AtomicUsize::new(0),
        addresses,
    });
    let prepared = PreparedNtpSync {
        plan: NativeNtpPlan {
            enabled: true,
            server: "localhost".into(),
            domain_resolver: Some(DnsResolverId::from_index(0)),
            ..NativeNtpPlan::default()
        },
        clock: Arc::new(NtpClock::new(true)),
        platform: PlatformNetwork::default(),
        groups: None,
        leaves: Box::new([]),
        fallback_resolver: Some(resolver.clone()),
        dns_slot: None,
        log_runtime: None,
        os_clock_writer: None,
        host_now_ms_fn: None,
    };
    (prepared, resolver)
}

#[tokio::test]
async fn a_named_lookup_failure_does_not_fall_back_to_system_dns() {
    let (prepared, resolver) = with_resolver(Vec::new());
    let result = resolve_ntp_addrs(
        &prepared,
        prepared.plan.domain_resolver,
        Instant::now() + Duration::from_secs(30),
        &CancellationToken::new(),
    )
    .await;
    assert!(result.is_err(), "explicit lookup returned {result:?}");
    assert_eq!(resolver.calls.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn canonical_duplicates_do_not_consume_more_time_slices() {
    let v4 = Ipv4Addr::LOCALHOST;
    let v6 = Ipv6Addr::LOCALHOST;
    let (prepared, _) = with_resolver(vec![
        v4.to_ipv6_mapped().into(),
        v6.into(),
        v4.into(),
        v6.into(),
    ]);
    let result = resolve_ntp_addrs(
        &prepared,
        prepared.plan.domain_resolver,
        Instant::now() + Duration::from_secs(30),
        &CancellationToken::new(),
    )
    .await
    .expect("canonical candidate list");
    assert_eq!(
        result,
        [SocketAddr::from((v4, 123)), SocketAddr::from((v6, 123))]
    );
}

#[tokio::test]
async fn direct_round_reaches_a_second_socket_when_the_first_peer_is_silent() {
    let (prepared, _) = with_resolver(Vec::new());
    let target = resolve_detour_target(&prepared).expect("direct NTP target");
    let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("silent peer");
    let ready = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("ready peer");
    let addrs = [
        silent.local_addr().expect("silent endpoint"),
        ready.local_addr().expect("ready endpoint"),
    ];
    let stop = CancellationToken::new();
    let deadline = Instant::now() + Duration::from_secs(180);
    let peers = async {
        let mut request = [0_u8; NTP_PACKET_BYTES];
        let (size, _) = silent
            .recv_from(&mut request)
            .await
            .expect("first datagram");
        assert_eq!(size, NTP_PACKET_BYTES);
        // Advance only after delivery. Real socket I/O always uses a running clock.
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(100)).await;
        tokio::time::resume();
        let (size, peer) = ready
            .recv_from(&mut request)
            .await
            .expect("second datagram");
        assert_eq!(size, NTP_PACKET_BYTES);
        let reply = super::tests::build_ntp_reply(&request, system_now_unix_ms());
        let sent = ready
            .send_to(&reply, peer)
            .await
            .expect("reply from second peer");
        assert_eq!(sent, NTP_PACKET_BYTES);
    };
    let (sample, ()) = tokio::time::timeout(Duration::from_secs(150), async {
        tokio::join!(
            exchange_candidates(&prepared, &target, &addrs, deadline, &stop),
            peers
        )
    })
    .await
    .expect("second exchange should start within the same round");
    sample.expect("the second peer provides the sample");
    assert!(!stop.is_cancelled());
}

#[tokio::test]
async fn a_blocked_direct_set_never_reaches_the_socket() {
    let (mut prepared, resolver) = with_resolver(vec![Ipv4Addr::LOCALHOST.into()]);
    let filter = weneed_routing_core::EgressFilter {
        rules: Box::new([]),
        nat64_prefixes: Box::new([]),
        deny_non_global: true,
        default_allow: false,
    };
    prepared.plan.detour_index = Some(0);
    prepared.leaves = Box::new([NtpDetourLeaf::Direct(Box::new(NtpDirectTarget {
        platform: prepared.platform.clone(),
        source: None,
        dial_sources: DirectDialSources::default(),
        domain_resolver: None,
        egress_filter: Some(Arc::new(filter)),
    }))]);
    let error = sync_once(&prepared, &CancellationToken::new())
        .await
        .expect_err("denied set");
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(resolver.calls.load(Ordering::Relaxed), 1);
}

#[test]
fn transport_deadlines_and_cancellation_have_the_same_kind_on_both_paths() {
    use crate::PlatformNetworkError;
    for (source, expected) in [
        (
            PlatformNetworkError::DeadlineExceeded,
            io::ErrorKind::TimedOut,
        ),
        (PlatformNetworkError::Cancelled, io::ErrorKind::Interrupted),
        (PlatformNetworkError::PolicyPanicked, io::ErrorKind::Other),
    ] {
        assert_eq!(ntp_open_error("opening transport", source).kind(), expected);
    }
}

#[tokio::test]
async fn a_stopped_round_does_not_start_name_resolution() {
    let (prepared, resolver) = with_resolver(vec![Ipv4Addr::LOCALHOST.into()]);
    let stop = CancellationToken::new();
    stop.cancel();
    let result = sync_once(&prepared, &stop)
        .await
        .expect_err("already stopped");
    assert_eq!(result.kind(), io::ErrorKind::Interrupted);
    assert_eq!(resolver.calls.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn exhausted_deadline_does_not_start_name_resolution() {
    let (prepared, resolver) = with_resolver(vec![Ipv4Addr::LOCALHOST.into()]);
    let error = resolve_ntp_addrs(
        &prepared,
        prepared.plan.domain_resolver,
        tokio::time::Instant::now().into_std(),
        &CancellationToken::new(),
    )
    .await
    .expect_err("exhausted deadline");
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(resolver.calls.load(Ordering::Relaxed), 0);
}
