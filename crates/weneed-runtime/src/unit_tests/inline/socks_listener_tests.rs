// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use weneed_config_adapter::{CoreConfigPlan, parse_native_config_json};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};

use crate::{
    AllowAllSocketPolicy, PendingSocksConnect, PlatformNetwork, PlatformNetworkCoverage,
    PlatformNetworkPurpose, SocksSessionDispatcher, TcpDispatchError, TcpDispatchOutcome,
    TcpDispatcher,
};

use super::{
    SocksListenerPolicy, SocksListenerPolicyError, SocksListenerStartError,
    SocksListenerTermination, prepare_socks_listener,
};

const TEST_POLL: Duration = Duration::from_millis(10);
const TEST_TIMEOUT: Duration = Duration::from_secs(3);

struct BlackholeDispatcher;

impl SocksSessionDispatcher for BlackholeDispatcher {
    fn cancellation_bound(&self) -> Option<Duration> {
        Some(TEST_POLL)
    }

    fn dispatch_socks(
        &self,
        _pending: PendingSocksConnect,
        _deadline: Instant,
        _cancellation: &CancellationToken,
    ) -> Result<TcpDispatchOutcome, TcpDispatchError> {
        Ok(TcpDispatchOutcome::Blocked)
    }
}

struct PanickingDispatcher;

impl SocksSessionDispatcher for PanickingDispatcher {
    fn cancellation_bound(&self) -> Option<Duration> {
        Some(TEST_POLL)
    }

    fn dispatch_socks(
        &self,
        _pending: PendingSocksConnect,
        _deadline: Instant,
        _cancellation: &CancellationToken,
    ) -> Result<TcpDispatchOutcome, TcpDispatchError> {
        panic!("private dispatcher panic payload")
    }
}

struct UnboundedDispatcher;

impl SocksSessionDispatcher for UnboundedDispatcher {
    fn dispatch_socks(
        &self,
        _pending: PendingSocksConnect,
        _deadline: Instant,
        _cancellation: &CancellationToken,
    ) -> Result<TcpDispatchOutcome, TcpDispatchError> {
        Ok(TcpDispatchOutcome::Blocked)
    }
}

struct NeverResolver;

impl Resolver for NeverResolver {
    fn lookup(
        &self,
        _domain: &DomainName,
        _query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("resolver must not run for a literal target")
    }
}

fn config(bound: SocketAddr) -> Arc<CoreConfigPlan> {
    config_with_route(bound, r#"{"rules":[{"action":{"type":"reject"}}]}"#)
}

fn config_with_route(bound: SocketAddr, route: &str) -> Arc<CoreConfigPlan> {
    Arc::new(
        parse_native_config_json(&format!(
            r#"{{
                "general":{{"schema":{{"major":1,"minor":0}}}},
                "inbound":[{{
                    "protocol":"socks","tag":"local",
                    "listen":{{"address":"{}","port":{}}},
                    "settings":{{"versions":["5"],"udpRelay":false}}
                }}],
                "outbound":[{{"protocol":"direct","tag":"direct"}}],
                "route":{route}
            }}"#,
            bound.ip(),
            bound.port()
        ))
        .unwrap(),
    )
}

fn policy(pending: usize, active: usize) -> SocksListenerPolicy {
    SocksListenerPolicy::new(
        pending,
        active,
        TEST_POLL,
        Duration::from_secs(1),
        crate::SocksSessionPolicy::new(
            crate::SocksHandshakePolicy::new(Duration::from_millis(500), TEST_POLL).unwrap(),
            Duration::from_millis(750),
            TEST_POLL,
        )
        .unwrap(),
    )
    .unwrap()
}

fn dynamic_bound() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let bound = listener.local_addr().unwrap();
    (listener, bound)
}

fn connect_request(bound: SocketAddr) -> Vec<u8> {
    let SocketAddr::V4(bound) = bound else {
        panic!("tests use IPv4 loopback")
    };
    let mut request = vec![5, 1, 0, 5, 1, 0, 1];
    request.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
    request.extend_from_slice(&bound.port().to_be_bytes());
    request
}

fn read_blackhole_response(client: &mut TcpStream) {
    let mut method = [0_u8; 2];
    client.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut reply = [0_u8; 10];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(reply[0..4], [5, 2, 0, 1]);
}

fn read_success_response(client: &mut TcpStream) {
    let mut method = [0_u8; 2];
    client.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut reply = [0_u8; 10];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(reply[0..4], [5, 0, 0, 1]);
}

fn wait_until(mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + TEST_TIMEOUT;
    while !predicate() {
        assert!(Instant::now() < deadline, "condition did not become true");
        std::thread::yield_now();
    }
}

#[test]
fn adopted_listener_serves_blackhole_and_shutdown_rebinds_with_zero_resources() {
    let (listener, bound) = dynamic_bound();
    let prepared = prepare_socks_listener(config(bound), 0).unwrap();
    assert_eq!(prepared.bind_addr(), bound);
    let bound_listener = prepared.adopt(listener).unwrap();
    let service = bound_listener
        .start(Arc::new(BlackholeDispatcher), policy(2, 2))
        .unwrap();

    let mut client = TcpStream::connect(bound).unwrap();
    client.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
    client.write_all(&connect_request(bound)).unwrap();
    read_blackhole_response(&mut client);
    drop(client);
    wait_until(|| service.report().blocked() == 1);

    let run = service.shutdown();
    assert_eq!(
        run.termination(),
        SocksListenerTermination::ShutdownRequested
    );
    assert_eq!(run.report().accepted(), 1);
    assert_eq!(run.report().blocked(), 1);
    assert_eq!(run.report().pending(), 0);
    assert_eq!(run.report().active(), 0);
    drop(TcpListener::bind(bound).unwrap());
}

#[test]
fn pending_capacity_keeps_the_next_connection_in_the_kernel_backlog() {
    let (listener, bound) = dynamic_bound();
    let service = prepare_socks_listener(config(bound), 0)
        .unwrap()
        .adopt(listener)
        .unwrap()
        .start(Arc::new(BlackholeDispatcher), policy(1, 2))
        .unwrap();

    let slow = TcpStream::connect(bound).unwrap();
    wait_until(|| {
        let report = service.report();
        report.pending() == 1 && report.handshakes_started() == 1
    });
    let mut next = TcpStream::connect(bound).unwrap();
    next.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    next.write_all(&connect_request(bound)).unwrap();
    let mut byte = [0_u8; 1];
    let error = next.read(&mut byte).unwrap_err();
    assert!(matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ));
    assert_eq!(service.report().accepted(), 1);
    assert_eq!(service.report().pending(), 1);

    drop(slow);
    wait_until(|| {
        let report = service.report();
        report.accepted() == 2 && report.handshakes_started() == 2
    });
    next.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
    read_blackhole_response(&mut next);
    drop(next);
    wait_until(|| service.report().blocked() == 1);
    let run = service.shutdown();
    assert_eq!(run.report().accepted(), 2);
    assert_eq!(run.report().peak_pending(), 1);
    assert_eq!(run.report().pending(), 0);
    assert_eq!(run.report().active(), 0);
    assert!(run.report().backpressure_events() > 0);
}

#[test]
fn active_capacity_excludes_listener_sockets_from_platform_policy() {
    let (listener, bound) = dynamic_bound();
    let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    target_listener.set_nonblocking(true).unwrap();
    let target = target_listener.local_addr().unwrap();
    let plan = config_with_route(bound, r#"{"final":"direct"}"#);
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
    );
    let dispatcher = TcpDispatcher::from_plans(
        plan.outbounds(),
        plan.routing(),
        NeverResolver,
        FirstAddress,
        platform.clone(),
        TEST_POLL,
    )
    .unwrap()
    .with_cancellation_bound(TEST_POLL)
    .unwrap();
    let service = prepare_socks_listener(plan, 0)
        .unwrap()
        .adopt(listener)
        .unwrap()
        .start(Arc::new(dispatcher), policy(2, 1))
        .unwrap();

    let target_worker = std::thread::spawn(move || {
        let deadline = Instant::now() + TEST_TIMEOUT;
        let mut completed = 0;
        while completed < 2 {
            match target_listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    stream.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
                    let mut received = Vec::new();
                    stream.read_to_end(&mut received).unwrap();
                    completed += 1;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "target accept timed out");
                    std::thread::yield_now();
                }
                Err(error) => panic!("target accept failed: {error:?}"),
            }
        }
        completed
    });

    let mut first = TcpStream::connect(bound).unwrap();
    first.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
    first.write_all(&connect_request(target)).unwrap();
    read_success_response(&mut first);
    wait_until(|| {
        let report = service.report();
        report.active() == 1 && report.pending() == 0
    });

    let mut next = TcpStream::connect(bound).unwrap();
    next.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    next.write_all(&connect_request(target)).unwrap();
    let mut byte = [0_u8; 1];
    let error = next.read(&mut byte).unwrap_err();
    assert!(matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ));
    assert_eq!(service.report().accepted(), 1);

    first.shutdown(Shutdown::Write).unwrap();
    let mut eof = Vec::new();
    first.read_to_end(&mut eof).unwrap();
    assert_eq!(eof, [] as [u8; 0]);
    wait_until(|| service.report().accepted() == 2);
    next.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
    read_success_response(&mut next);
    next.shutdown(Shutdown::Write).unwrap();
    next.read_to_end(&mut eof).unwrap();
    wait_until(|| service.report().completed() == 2);

    let run = service.shutdown();
    assert_eq!(run.report().peak_active(), 1);
    assert_eq!(run.report().completed(), 2);
    assert_eq!(run.report().pending(), 0);
    assert_eq!(run.report().active(), 0);
    assert!(run.report().backpressure_events() > 0);
    assert_eq!(target_worker.join().unwrap(), 2);
    assert_eq!(platform.report().sockets_created(), 2);
    assert_eq!(platform.report().policy_calls(), 2);
    assert_eq!(platform.report().connects_completed(), 2);
}

#[test]
fn shutdown_cancels_and_joins_a_stalled_handshake() {
    let (listener, bound) = dynamic_bound();
    let service = prepare_socks_listener(config(bound), 0)
        .unwrap()
        .adopt(listener)
        .unwrap()
        .start(Arc::new(BlackholeDispatcher), policy(1, 1))
        .unwrap();
    let mut client = TcpStream::connect(bound).unwrap();
    client.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
    wait_until(|| {
        let report = service.report();
        report.pending() == 1 && report.handshakes_started() == 1
    });

    let started = Instant::now();
    let run = service.shutdown();
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(run.report().cancelled(), 1);
    assert_eq!(run.report().pending(), 0);
    assert_eq!(run.report().active(), 0);
    let mut byte = [0_u8; 1];
    assert_eq!(client.read(&mut byte).unwrap(), 0);
    drop(TcpListener::bind(bound).unwrap());
}

#[test]
fn accept_shutdown_race_has_only_owned_or_closed_outcomes() {
    let mut accepted_total = 0;
    for iteration in 0..24 {
        let (listener, bound) = dynamic_bound();
        let service = prepare_socks_listener(config(bound), 0)
            .unwrap()
            .adopt(listener)
            .unwrap()
            .start(Arc::new(BlackholeDispatcher), policy(2, 2))
            .unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let connector_barrier = Arc::clone(&barrier);
        let connector = std::thread::spawn(move || {
            connector_barrier.wait();
            let Ok(mut client) = TcpStream::connect(bound) else {
                return;
            };
            let _ignored = client.set_read_timeout(Some(Duration::from_millis(500)));
            let _ignored = client.write_all(&connect_request(bound));
            let mut response = Vec::new();
            let _ignored = client.read_to_end(&mut response);
        });
        barrier.wait();
        if iteration % 2 == 1 {
            wait_until(|| service.report().accepted() == 1);
        }
        let run = service.shutdown();
        connector.join().unwrap();
        let report = run.report();
        accepted_total += report.accepted();
        assert_eq!(report.pending(), 0);
        assert_eq!(report.active(), 0);
        assert_eq!(
            report.accepted(),
            report.completed()
                + report.blocked()
                + report.cancelled()
                + report.failed()
                + report.panicked()
                + report.accept_closed_races()
        );
        drop(TcpListener::bind(bound).unwrap());
    }
    assert!(accepted_total >= 12);
}

#[test]
fn worker_panic_is_redacted_joined_and_does_not_leak_capacity() {
    let (listener, bound) = dynamic_bound();
    let service = prepare_socks_listener(config(bound), 0)
        .unwrap()
        .adopt(listener)
        .unwrap()
        .start(Arc::new(PanickingDispatcher), policy(1, 1))
        .unwrap();
    let mut client = TcpStream::connect(bound).unwrap();
    client.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
    client.write_all(&connect_request(bound)).unwrap();
    let mut method = [0_u8; 2];
    client.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, [] as [u8; 0]);
    wait_until(|| service.report().panicked() == 1);
    assert!(!format!("{:?}", service.report()).contains("private dispatcher"));

    let run = service.shutdown();
    assert_eq!(run.report().panicked(), 1);
    assert_eq!(run.report().pending(), 0);
    assert_eq!(run.report().active(), 0);
}

#[test]
fn policy_and_start_reject_unbounded_ownership_before_a_worker_exists() {
    assert_eq!(
        SocksListenerPolicy::new(0, 1, TEST_POLL, TEST_TIMEOUT, policy(1, 1).session())
            .unwrap_err(),
        SocksListenerPolicyError::ZeroPendingHandshakes
    );
    assert_eq!(
        SocksListenerPolicy::new(1, 0, TEST_POLL, TEST_TIMEOUT, policy(1, 1).session())
            .unwrap_err(),
        SocksListenerPolicyError::ZeroActiveSessions
    );

    let (listener, bound) = dynamic_bound();
    let error = prepare_socks_listener(config(bound), 0)
        .unwrap()
        .adopt(listener)
        .unwrap()
        .start(Arc::new(UnboundedDispatcher), policy(1, 1))
        .unwrap_err();
    assert_eq!(error, SocksListenerStartError::UnboundedDispatcher);
    drop(TcpListener::bind(bound).unwrap());
}

#[test]
fn preparation_is_pure_and_rejects_an_unknown_inbound_index() {
    let (_listener, bound) = dynamic_bound();
    let plan = config(bound);
    let error = prepare_socks_listener(plan, 1).unwrap_err();
    assert_eq!(error.inbound_index(), Some(1));
}
