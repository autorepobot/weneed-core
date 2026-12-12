// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;
use weneed_config_adapter::{CoreConfigPlan, parse_native_config_json};
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_socks_wire::{SocksReplyCode, encode_connect_reply};

use crate::{
    AllowAllSocketPolicy, PendingSocksConnect, PlatformNetwork, PlatformNetworkCoverage,
    PlatformNetworkPurpose, PlatformNetworkReport, SocksHandshakeIoError, SocksHandshakePolicy,
    SocksHandshakeRejection, TcpDispatchError, TcpDispatchOutcome, TcpDispatcher,
};

#[test]
fn relay_pair_uses_the_session_owner_for_uplink_and_one_downlink_child() {
    let owner = std::thread::current().id();
    let uplink_thread = Arc::new(Mutex::new(None));
    let downlink_thread = Arc::new(Mutex::new(None));
    let uplink_observer = Arc::clone(&uplink_thread);
    let downlink_observer = Arc::clone(&downlink_thread);

    let outcomes = run_scoped_relay_pair(
        move || {
            *uplink_observer.lock().unwrap() = Some(std::thread::current().id());
            RelayDirectionOutcome::Eof
        },
        move || {
            *downlink_observer.lock().unwrap() = Some(std::thread::current().id());
            RelayDirectionOutcome::Eof
        },
    );

    assert_eq!(
        outcomes,
        (RelayDirectionOutcome::Eof, RelayDirectionOutcome::Eof)
    );
    assert_eq!(*uplink_thread.lock().unwrap(), Some(owner));
    assert_ne!(*downlink_thread.lock().unwrap(), Some(owner));
}

use super::{
    RelayDirectionOutcome, SocksRelayDirection, SocksRelayOperation, SocksSessionDispatcher,
    SocksSessionError, SocksSessionPolicy, SocksSessionPolicyError, SocksSessionTermination,
    classify_relay_half_close_error, run_scoped_relay_pair, serve_socks_session,
};

const TEST_TIMEOUT: Duration = Duration::from_secs(3);
const TEST_POLL: Duration = Duration::from_millis(10);

struct NeverResolver;

impl Resolver for NeverResolver {
    fn lookup(
        &self,
        _domain: &DomainName,
        _query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("resolver must not run")
    }
}

fn noauth_plan(route: &str) -> CoreConfigPlan {
    parse_native_config_json(&format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}}}},
            "inbound":[{{
                "protocol":"socks","tag":"local",
                "listen":{{"address":"127.0.0.1","port":1080}},
                "settings":{{"versions":["5"],"udpRelay":false}}
            }}],
            "outbound":[{{"protocol":"direct","tag":"direct"}}],
            "route":{route}
        }}"#
    ))
    .unwrap()
}

fn session_policy() -> SocksSessionPolicy {
    SocksSessionPolicy::new(
        SocksHandshakePolicy::new(Duration::from_secs(1), TEST_POLL).unwrap(),
        TEST_TIMEOUT,
        TEST_POLL,
    )
    .unwrap()
}

fn accepted_pair() -> (SocketAddr, TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let bound = listener.local_addr().unwrap();
    let client = TcpStream::connect(bound).unwrap();
    let (server, _) = listener.accept().unwrap();
    client.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
    client.set_write_timeout(Some(TEST_TIMEOUT)).unwrap();
    (bound, client, server)
}

#[test]
fn initial_payload_retains_each_partial_write_before_cancellation() {
    struct PartialWriter<'a> {
        calls: usize,
        cancellation: &'a CancellationToken,
    }

    impl Write for PartialWriter<'_> {
        fn write(&mut self, input: &[u8]) -> io::Result<usize> {
            self.calls += 1;
            match self.calls {
                1 => {
                    assert_eq!(input, b"12345678");
                    Ok(3)
                }
                2 => {
                    assert_eq!(input, b"45678");
                    Err(io::ErrorKind::Interrupted.into())
                }
                3 => {
                    assert_eq!(input, b"45678");
                    self.cancellation.cancel();
                    Ok(2)
                }
                _ => panic!("cancellation must stop the remaining prefix"),
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let (_, _peer, client) = accepted_pair();
    let abort = super::RelayAbort::new_for_test(client);
    let cancellation = CancellationToken::new();
    let mut writer = PartialWriter {
        calls: 0,
        cancellation: &cancellation,
    };
    let mut committed = 0;
    assert!(matches!(
        super::write_initial_payload_bytes(
            &mut writer,
            b"12345678",
            &cancellation,
            &abort,
            &mut committed,
        ),
        Ok(super::InitialPayloadControl::Cancelled)
    ));
    assert_eq!(writer.calls, 3);
    assert_eq!(committed, 5);
}

fn ipv4_connect_request(target: SocketAddr, suffix: &[u8]) -> Vec<u8> {
    let SocketAddr::V4(target) = target else {
        panic!("test target must be IPv4")
    };
    let mut bytes = vec![5, 1, 0, 1];
    bytes.extend_from_slice(&target.ip().octets());
    bytes.extend_from_slice(&target.port().to_be_bytes());
    bytes.extend_from_slice(suffix);
    bytes
}

#[test]
fn freedom_success_reply_precedes_exact_prefix_and_preserves_both_half_closes() {
    let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = target_listener.local_addr().unwrap();
    let plan = noauth_plan(r#"{"final":"direct"}"#);
    let platform = PlatformNetwork::new(
        std::sync::Arc::new(AllowAllSocketPolicy),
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
    .unwrap();
    let socks = plan.inbounds()[0].socks().unwrap();
    let (bound, mut client, server) = accepted_pair();
    let cancellation = CancellationToken::new();

    std::thread::scope(|scope| {
        let target_worker = scope.spawn(|| {
            let (mut stream, _) = target_listener.accept().unwrap();
            stream.set_read_timeout(Some(TEST_TIMEOUT)).unwrap();
            let mut received = Vec::new();
            stream.read_to_end(&mut received).unwrap();
            stream.write_all(b"target response").unwrap();
            stream.shutdown(Shutdown::Write).unwrap();
            received
        });
        let session_worker = scope.spawn(|| {
            serve_socks_session(
                server,
                socks,
                &dispatcher,
                Instant::now(),
                session_policy(),
                &cancellation,
            )
        });

        let mut request = vec![5, 1, 0];
        request.extend_from_slice(&ipv4_connect_request(target, b"pipelined payload"));
        client.write_all(&request).unwrap();

        let mut method = [0_u8; 2];
        client.read_exact(&mut method).unwrap();
        assert_eq!(method, [5, 0]);
        let expected = encode_connect_reply(SocksReplyCode::Succeeded, bound);
        let mut reply = vec![0_u8; expected.as_slice().len()];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(reply, expected.as_slice());

        client.shutdown(Shutdown::Write).unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).unwrap();
        assert_eq!(response, b"target response");
        assert_eq!(target_worker.join().unwrap(), b"pipelined payload");
        assert_eq!(
            session_worker.join().unwrap().unwrap(),
            SocksSessionTermination::EndOfStream
        );
    });

    assert_eq!(platform.report().connects_completed(), 1);
    assert_eq!(dispatcher.report().established(), 1);
}

#[test]
fn established_relay_cancellation_closes_both_sockets_and_joins_workers() {
    let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = target_listener.local_addr().unwrap();
    let plan = noauth_plan(r#"{"final":"direct"}"#);
    let platform = PlatformNetwork::new(
        std::sync::Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
    );
    let dispatcher = TcpDispatcher::from_plans(
        plan.outbounds(),
        plan.routing(),
        NeverResolver,
        FirstAddress,
        platform,
        TEST_POLL,
    )
    .unwrap();
    let socks = plan.inbounds()[0].socks().unwrap();
    let (bound, mut client, server) = accepted_pair();
    let cancellation = CancellationToken::new();

    std::thread::scope(|scope| {
        let target_worker = scope.spawn(|| {
            let (mut stream, _) = target_listener.accept().unwrap();
            let mut received = Vec::new();
            stream.read_to_end(&mut received).unwrap();
            received
        });
        let session_worker = scope.spawn(|| {
            serve_socks_session(
                server,
                socks,
                &dispatcher,
                Instant::now(),
                session_policy(),
                &cancellation,
            )
        });
        let mut request = vec![5, 1, 0];
        request.extend_from_slice(&ipv4_connect_request(target, &[]));
        client.write_all(&request).unwrap();
        let mut method = [0_u8; 2];
        client.read_exact(&mut method).unwrap();
        assert_eq!(method, [5, 0]);
        let expected = encode_connect_reply(SocksReplyCode::Succeeded, bound);
        let mut reply = vec![0_u8; expected.as_slice().len()];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(reply, expected.as_slice());

        let cancelled_at = Instant::now();
        cancellation.cancel();
        assert_eq!(
            session_worker.join().unwrap().unwrap(),
            SocksSessionTermination::Cancelled
        );
        assert!(cancelled_at.elapsed() < Duration::from_secs(1));
        assert_eq!(target_worker.join().unwrap(), [] as [u8; 0]);
    });
}

#[test]
fn half_close_failure_obeys_published_cancellation_or_abort() {
    let failure = SocksSessionError::RelayIo {
        direction: SocksRelayDirection::Uplink,
        operation: SocksRelayOperation::HalfClose,
        kind: io::ErrorKind::NotConnected,
    };
    assert_eq!(
        classify_relay_half_close_error(
            SocksRelayDirection::Uplink,
            io::ErrorKind::NotConnected,
            Some(RelayDirectionOutcome::Cancelled),
        ),
        RelayDirectionOutcome::Cancelled
    );
    assert_eq!(
        classify_relay_half_close_error(
            SocksRelayDirection::Uplink,
            io::ErrorKind::NotConnected,
            Some(RelayDirectionOutcome::Aborted),
        ),
        RelayDirectionOutcome::Aborted
    );
    assert_eq!(
        classify_relay_half_close_error(
            SocksRelayDirection::Uplink,
            io::ErrorKind::NotConnected,
            None,
        ),
        RelayDirectionOutcome::Failed(failure)
    );
}

#[test]
fn blackhole_writes_connection_not_allowed_without_platform_work() {
    let plan = noauth_plan(r#"{"rules":[{"action":{"type":"reject"}}]}"#);
    let platform = PlatformNetwork::new(
        std::sync::Arc::new(AllowAllSocketPolicy),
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
    .unwrap();
    let socks = plan.inbounds()[0].socks().unwrap();
    let (bound, mut client, server) = accepted_pair();
    let cancellation = CancellationToken::new();

    std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            serve_socks_session(
                server,
                socks,
                &dispatcher,
                Instant::now(),
                session_policy(),
                &cancellation,
            )
        });
        let mut request = vec![5, 1, 0];
        request.extend_from_slice(&ipv4_connect_request(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 9)),
            b"discarded",
        ));
        client.write_all(&request).unwrap();
        let mut method = [0_u8; 2];
        client.read_exact(&mut method).unwrap();
        assert_eq!(method, [5, 0]);
        let expected = encode_connect_reply(SocksReplyCode::ConnectionNotAllowed, bound);
        let mut reply = vec![0_u8; expected.as_slice().len()];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(reply, expected.as_slice());
        assert_eq!(
            worker.join().unwrap().unwrap(),
            SocksSessionTermination::Blocked
        );
    });

    assert_eq!(platform.report(), PlatformNetworkReport::default());
    assert_eq!(dispatcher.report().blocked(), 1);
}

struct FailingDispatcher {
    calls: AtomicUsize,
    error: TcpDispatchError,
}

impl SocksSessionDispatcher for FailingDispatcher {
    fn dispatch_socks(
        &self,
        _pending: PendingSocksConnect,
        _deadline: Instant,
        _cancellation: &CancellationToken,
    ) -> Result<TcpDispatchOutcome, TcpDispatchError> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        Err(self.error)
    }
}

#[test]
fn parsed_dispatch_failure_writes_only_its_stable_reply() {
    let plan = noauth_plan(r#"{"rules":[{"action":{"type":"reject"}}]}"#);
    let socks = plan.inbounds()[0].socks().unwrap();
    let (bound, mut client, server) = accepted_pair();
    let dispatcher = FailingDispatcher {
        calls: AtomicUsize::new(0),
        error: TcpDispatchError::DnsNoAddress,
    };
    let cancellation = CancellationToken::new();

    std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            serve_socks_session(
                server,
                socks,
                &dispatcher,
                Instant::now(),
                session_policy(),
                &cancellation,
            )
        });
        let mut request = vec![5, 1, 0];
        request.extend_from_slice(&ipv4_connect_request(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 443)),
            &[],
        ));
        client.write_all(&request).unwrap();
        let mut method = [0_u8; 2];
        client.read_exact(&mut method).unwrap();
        assert_eq!(method, [5, 0]);
        let expected = encode_connect_reply(SocksReplyCode::HostUnreachable, bound);
        let mut reply = vec![0_u8; expected.as_slice().len()];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(reply, expected.as_slice());
        assert_eq!(
            worker.join().unwrap().unwrap_err(),
            SocksSessionError::Dispatch(TcpDispatchError::DnsNoAddress)
        );
    });
    assert_eq!(dispatcher.calls.load(Ordering::Acquire), 1);
}

struct NeverDispatcher;

impl SocksSessionDispatcher for NeverDispatcher {
    fn dispatch_socks(
        &self,
        _pending: PendingSocksConnect,
        _deadline: Instant,
        _cancellation: &CancellationToken,
    ) -> Result<TcpDispatchOutcome, TcpDispatchError> {
        panic!("dispatcher must not run before password authentication")
    }
}

#[test]
fn connect_shape_rejections_commit_their_stable_reply_without_dispatch() {
    let plan = noauth_plan(r#"{"rules":[{"action":{"type":"reject"}}]}"#);
    let socks = plan.inbounds()[0].socks().unwrap();
    let cases: [(&[u8], SocksReplyCode); 3] = [
        (
            &[5, 2, 0, 1, 127, 0, 0, 1, 0, 80],
            SocksReplyCode::CommandNotSupported,
        ),
        (&[5, 1, 0, 9], SocksReplyCode::AddressTypeNotSupported),
        (
            &[5, 1, 1, 1, 127, 0, 0, 1, 0, 80],
            SocksReplyCode::GeneralFailure,
        ),
    ];

    for (request, code) in cases {
        let (bound, mut client, server) = accepted_pair();
        let cancellation = CancellationToken::new();
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| {
                serve_socks_session(
                    server,
                    socks,
                    &NeverDispatcher,
                    Instant::now(),
                    session_policy(),
                    &cancellation,
                )
            });
            let mut input = vec![5, 1, 0];
            input.extend_from_slice(request);
            client.write_all(&input).unwrap();

            let mut method = [0_u8; 2];
            client.read_exact(&mut method).unwrap();
            assert_eq!(method, [5, 0]);
            let expected = encode_connect_reply(code, bound);
            let mut reply = vec![0_u8; expected.as_slice().len()];
            client.read_exact(&mut reply).unwrap();
            assert_eq!(reply, expected.as_slice());
            assert!(matches!(
                worker.join().unwrap(),
                Err(SocksSessionError::Handshake(_))
            ));
        });
    }
}

#[test]
fn password_rejection_commits_auth_failure_without_dispatch() {
    let plan = parse_native_config_json(
        r#"{
            "general":{"schema":{"major":1,"minor":0}},
            "inbound":[{
                "protocol":"socks","tag":"local",
                "listen":{"address":"127.0.0.1","port":1080},
                "settings":{
                    "versions":["5"],"udpRelay":false,
                    "users":[{"username":"right","password":"secret"}]
                }
            }],
            "outbound":[{"protocol":"direct","tag":"direct"}],
            "route":{"rules":[{"action":{"type":"reject"}}]}
        }"#,
    )
    .unwrap();
    let socks = plan.inbounds()[0].socks().unwrap();
    let (_bound, mut client, server) = accepted_pair();
    let cancellation = CancellationToken::new();

    std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            serve_socks_session(
                server,
                socks,
                &NeverDispatcher,
                Instant::now(),
                session_policy(),
                &cancellation,
            )
        });
        client.write_all(&[5, 1, 2]).unwrap();
        let mut method = [0_u8; 2];
        client.read_exact(&mut method).unwrap();
        assert_eq!(method, [5, 2]);
        client
            .write_all(&[1, 3, b'b', b'a', b'd', 3, b'b', b'a', b'd'])
            .unwrap();
        let mut auth = [0_u8; 2];
        client.read_exact(&mut auth).unwrap();
        assert_eq!(auth, [1, 1]);
        assert_eq!(
            worker.join().unwrap().unwrap_err(),
            SocksSessionError::Handshake(SocksHandshakeIoError::Rejected(
                SocksHandshakeRejection::InvalidCredentials
            ))
        );
    });
}

#[test]
fn session_policy_rejects_refreshable_or_unobservable_lifetimes() {
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(2), TEST_POLL).unwrap();
    assert_eq!(
        SocksSessionPolicy::new(handshake, Duration::from_secs(1), TEST_POLL).unwrap_err(),
        SocksSessionPolicyError::EstablishmentShorterThanHandshake
    );
    assert_eq!(
        SocksSessionPolicy::new(handshake, TEST_TIMEOUT, Duration::ZERO).unwrap_err(),
        SocksSessionPolicyError::ZeroRelayPollInterval
    );
}

#[test]
fn relay_terminal_diagnostic_requires_an_observed_direction_cancellation() {
    let cancelled = Ok(SocksSessionTermination::Cancelled);
    assert_eq!(
        super::relay_terminal_diagnostic(
            RelayDirectionOutcome::Cancelled,
            RelayDirectionOutcome::Aborted,
            &cancelled,
        ),
        "DirectCallerCancellation"
    );
    assert_eq!(
        super::relay_terminal_diagnostic(
            RelayDirectionOutcome::Aborted,
            RelayDirectionOutcome::Aborted,
            &cancelled,
        ),
        "UnprovenCallerCancellation"
    );
    let io_cancelled = RelayDirectionOutcome::CancelledIo {
        direction: SocksRelayDirection::Downlink,
        operation: SocksRelayOperation::Read,
        kind: io::ErrorKind::ConnectionAborted,
    };
    assert_eq!(
        super::relay_terminal_diagnostic(
            RelayDirectionOutcome::Cancelled,
            io_cancelled,
            &cancelled,
        ),
        "CallerReadCancelledIo"
    );
    assert_eq!(
        super::relay_terminal_diagnostic(
            RelayDirectionOutcome::Cancelled,
            io_cancelled,
            &Err(SocksSessionError::RelayAborted),
        ),
        "Failed"
    );
}

#[test]
fn relay_cancel_classification_never_promotes_unproven_io_or_replaces_hard_failure() {
    let cancellation = CancellationToken::new();
    for kind in [
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::ConnectionAborted,
        io::ErrorKind::InvalidData,
    ] {
        let error = io::Error::new(kind, "reliable downlink was cancelled");
        cancellation.cancel();
        let expected = SocksSessionError::RelayIo {
            direction: SocksRelayDirection::Downlink,
            operation: SocksRelayOperation::Read,
            kind,
        };
        assert_eq!(
            super::relay_read_error_outcome(
                SocksRelayDirection::Downlink,
                &error,
                &cancellation,
            ),
            RelayDirectionOutcome::Failed(expected)
        );
        let cancelled = RelayDirectionOutcome::CancelledIo {
            direction: SocksRelayDirection::Downlink,
            operation: SocksRelayOperation::Read,
            kind: io::ErrorKind::ConnectionAborted,
        };
        for (uplink, downlink) in [
            (RelayDirectionOutcome::Failed(expected), cancelled),
            (cancelled, RelayDirectionOutcome::Failed(expected)),
        ] {
            assert_eq!(
                super::classify_relay_outcomes(uplink, downlink, &cancellation),
                Err(expected)
            );
        }
    }
}
