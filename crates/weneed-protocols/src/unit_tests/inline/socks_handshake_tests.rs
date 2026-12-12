// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use weneed_config_adapter::{InboundHandlerPlan, parse_native_config_json};
use weneed_reality_server_flight::CancellationToken;
use weneed_socks_wire::MAX_HANDSHAKE_BUFFER_BYTES;

use super::*;

struct OwnedInbound(weneed_config_adapter::CoreConfigPlan);

impl std::ops::Deref for OwnedInbound {
    type Target = InboundHandlerPlan;

    fn deref(&self) -> &Self::Target {
        &self.0.inbounds()[0]
    }
}

fn no_auth_inbound() -> OwnedInbound {
    OwnedInbound(
        parse_native_config_json(
            r#"{
                "general":{"schema":{"major":1,"minor":0}},
                "inbound":[{
                    "tag":"socks-in",
                    "protocol":"socks",
                    "listen":{"address":"127.0.0.1","port":1080},
                    "settings":{"versions":["5"],"udpRelay":false}
                }],
                "outbound":[{"tag":"direct","protocol":"direct"}],
                "route":{"final":"direct"}
            }"#,
        )
        .unwrap(),
    )
}

fn password_inbound() -> OwnedInbound {
    OwnedInbound(
        parse_native_config_json(
            r#"{
                "general":{"schema":{"major":1,"minor":0}},
                "inbound":[{
                    "tag":"socks-in",
                    "protocol":"socks",
                    "listen":{"address":"127.0.0.1","port":1080},
                    "settings":{
                        "versions":["5"],
                        "udpRelay":false,
                        "users":[{"username":"user","password":"secret"}]
                    }
                }],
                "outbound":[{"tag":"direct","protocol":"direct"}],
                "route":{"final":"direct"}
            }"#,
        )
        .unwrap(),
    )
}

#[test]
fn no_auth_pipeline_waits_for_response_commit_and_preserves_payload_once() {
    let inbound = no_auth_inbound();
    let plan = inbound.socks().unwrap();
    let mut bytes = vec![5, 1, 0, 5, 1, 0, 3, 3, b'a', b'b', b'c', 0, 80];
    bytes.extend_from_slice(b"first payload");

    let mut handshake = SocksHandshake::new();
    handshake.feed(&bytes).unwrap();
    assert_eq!(
        handshake.advance(plan).unwrap(),
        SocksHandshakeStep::Send(SocksHandshakeResponse::Method([5, 0]))
    );
    assert_eq!(
        handshake.feed(b"must not be accepted"),
        Err(SocksHandshakeError::InputWhileResponsePending)
    );
    assert_eq!(
        handshake.advance(plan),
        Err(SocksHandshakeError::ResponsePending)
    );

    handshake.response_written().unwrap();
    let SocksHandshakeStep::Ready(pending) = handshake.advance(plan).unwrap() else {
        panic!("CONNECT must become ready after the method response is committed");
    };
    assert_eq!(
        pending.host(),
        &SocksConnectHost::Domain(b"abc".to_vec().into_boxed_slice())
    );
    assert_eq!(pending.port(), 80);
    assert_eq!(pending.initial_payload(), b"first payload");
    assert_eq!(handshake.buffered_bytes(), 0);
    assert_eq!(
        handshake.advance(plan),
        Err(SocksHandshakeError::AlreadyComplete)
    );
}

#[test]
fn password_pipeline_redacts_credentials_and_rejects_without_fallback() {
    let inbound = password_inbound();
    let plan = inbound.socks().unwrap();
    let mut bytes = vec![5, 1, 2, 1, 4];
    bytes.extend_from_slice(b"user");
    bytes.push(6);
    bytes.extend_from_slice(b"secret");
    bytes.extend_from_slice(&[5, 1, 0, 1, 192, 0, 2, 1, 0x01, 0xbb]);

    let mut handshake = SocksHandshake::new();
    handshake.feed(&bytes).unwrap();
    assert_eq!(
        handshake.advance(plan).unwrap(),
        SocksHandshakeStep::Send(SocksHandshakeResponse::Method([5, 2]))
    );
    handshake.response_written().unwrap();
    assert_eq!(
        handshake.advance(plan).unwrap(),
        SocksHandshakeStep::Send(SocksHandshakeResponse::Password([1, 0]))
    );
    let debug = format!("{handshake:?}");
    assert!(!debug.contains("user"));
    assert!(!debug.contains("secret"));
    handshake.response_written().unwrap();

    let SocksHandshakeStep::Ready(pending) = handshake.advance(plan).unwrap() else {
        panic!("authenticated CONNECT expected");
    };
    assert_eq!(
        pending.host(),
        &SocksConnectHost::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
    );
    assert_eq!(pending.port(), 443);

    let mut rejected = SocksHandshake::new();
    let mut invalid = vec![5, 1, 2, 1, 4];
    invalid.extend_from_slice(b"user");
    invalid.push(5);
    invalid.extend_from_slice(b"wrong");
    invalid.extend_from_slice(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 80]);
    rejected.feed(&invalid).unwrap();
    assert!(matches!(
        rejected.advance(plan),
        Ok(SocksHandshakeStep::Send(SocksHandshakeResponse::Method(_)))
    ));
    rejected.response_written().unwrap();
    assert_eq!(
        rejected.advance(plan).unwrap(),
        SocksHandshakeStep::Send(SocksHandshakeResponse::Password([1, 1]))
    );
    rejected.response_written().unwrap();
    assert_eq!(
        rejected.advance(plan).unwrap(),
        SocksHandshakeStep::Rejected(SocksHandshakeRejection::InvalidCredentials)
    );
    assert_eq!(
        rejected.advance(plan),
        Err(SocksHandshakeError::AlreadyComplete)
    );
}

#[test]
fn configured_method_must_be_offered_and_is_never_downgraded() {
    let inbound = no_auth_inbound();
    let plan = inbound.socks().unwrap();
    let mut handshake = SocksHandshake::new();
    handshake.feed(&[5, 1, 2]).unwrap();
    assert_eq!(
        handshake.advance(plan).unwrap(),
        SocksHandshakeStep::Send(SocksHandshakeResponse::Method([5, 0xff]))
    );
    handshake.response_written().unwrap();
    assert_eq!(
        handshake.advance(plan).unwrap(),
        SocksHandshakeStep::Rejected(SocksHandshakeRejection::NoAcceptableMethod)
    );
}

#[test]
fn connect_rejections_are_typed_for_the_session_reply_owner() {
    let inbound = no_auth_inbound();
    let plan = inbound.socks().unwrap();
    let cases: [(&[u8], SocksWireError, SocksReplyCode); 3] = [
        (
            &[5, 2, 0, 1],
            SocksWireError::UnsupportedCommand { command: 2 },
            SocksReplyCode::CommandNotSupported,
        ),
        (
            &[5, 1, 0, 9],
            SocksWireError::UnsupportedAddressType { address_type: 9 },
            SocksReplyCode::AddressTypeNotSupported,
        ),
        (
            &[5, 1, 1],
            SocksWireError::InvalidReserved { actual: 1 },
            SocksReplyCode::GeneralFailure,
        ),
    ];

    for (request, wire, reply) in cases {
        let mut handshake = SocksHandshake::new();
        let mut input = vec![5, 1, 0];
        input.extend_from_slice(request);
        handshake.feed(&input).unwrap();
        assert_eq!(
            handshake.advance(plan).unwrap(),
            SocksHandshakeStep::Send(SocksHandshakeResponse::Method([5, 0]))
        );
        handshake.response_written().unwrap();
        assert_eq!(
            handshake.advance(plan),
            Err(SocksHandshakeError::ConnectRejected { wire, reply })
        );
        assert_eq!(handshake.buffered_bytes(), 0);
        assert_eq!(
            handshake.advance(plan),
            Err(SocksHandshakeError::AlreadyComplete)
        );
    }
}

#[test]
fn byte_fragmentation_and_final_pipelined_read_are_lossless() {
    let inbound = no_auth_inbound();
    let plan = inbound.socks().unwrap();
    let request = [5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 53];
    let payload = b"dns request";
    let mut wire = request.to_vec();
    wire.extend_from_slice(payload);
    let mut cursor = 0;
    let mut response_count = 0;
    let mut handshake = SocksHandshake::new();

    loop {
        match handshake.advance(plan).unwrap() {
            SocksHandshakeStep::NeedInput { minimum } => {
                assert!(minimum > handshake.buffered_bytes());
                if cursor == request.len() - 1 {
                    handshake.feed(&wire[cursor..]).unwrap();
                    cursor = wire.len();
                } else {
                    handshake.feed(&wire[cursor..=cursor]).unwrap();
                    cursor += 1;
                }
            }
            SocksHandshakeStep::Send(response) => {
                assert_eq!(response, SocksHandshakeResponse::Method([5, 0]));
                response_count += 1;
                handshake.response_written().unwrap();
            }
            SocksHandshakeStep::Ready(pending) => {
                assert_eq!(cursor, wire.len());
                assert_eq!(pending.initial_payload(), payload);
                assert_eq!(response_count, 1);
                break;
            }
            SocksHandshakeStep::Rejected(reason) => panic!("unexpected rejection: {reason:?}"),
        }
    }
}

#[test]
fn storage_limit_and_transition_misuse_fail_closed() {
    let inbound = no_auth_inbound();
    let plan = inbound.socks().unwrap();
    let mut handshake = SocksHandshake::new();
    assert_eq!(
        handshake.response_written(),
        Err(SocksHandshakeError::ResponseAcknowledgementOutOfOrder)
    );
    assert_eq!(
        handshake.feed(&vec![0; MAX_HANDSHAKE_BUFFER_BYTES + 1]),
        Err(SocksHandshakeError::BufferLimitExceeded {
            attempted: MAX_HANDSHAKE_BUFFER_BYTES + 1,
            limit: MAX_HANDSHAKE_BUFFER_BYTES,
        })
    );
    assert_eq!(handshake.buffered_bytes(), 0);
    assert_eq!(
        handshake.advance(plan),
        Ok(SocksHandshakeStep::NeedInput { minimum: 1 })
    );
}

#[derive(Default)]
struct ScriptedIo {
    input: VecDeque<u8>,
    read_results: VecDeque<io::Result<usize>>,
    write_results: VecDeque<io::Result<usize>>,
    output: Vec<u8>,
    read_timeouts: Vec<Option<Duration>>,
    write_timeouts: Vec<Option<Duration>>,
    cancel_on_read: Option<CancellationToken>,
    read_timeout_results: VecDeque<io::Result<()>>,
    write_timeout_results: VecDeque<io::Result<()>>,
    io_errors: Vec<(&'static str, io::ErrorKind, Option<i32>)>,
}

impl ScriptedIo {
    fn with_input(input: &[u8]) -> Self {
        Self {
            input: input.iter().copied().collect(),
            ..Self::default()
        }
    }
}

impl HandshakeIo for ScriptedIo {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if let Some(cancellation) = self.cancel_on_read.take() {
            cancellation.cancel();
        }
        let maximum = self.read_results.pop_front().unwrap_or(Ok(buffer.len())).inspect_err(|e| self.io_errors.push(("read", e.kind(), e.raw_os_error())))?;
        let count = maximum.min(buffer.len()).min(self.input.len());
        for byte in &mut buffer[..count] {
            *byte = self.input.pop_front().unwrap();
        }
        Ok(count)
    }

    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let maximum = self.write_results.pop_front().unwrap_or(Ok(buffer.len())).inspect_err(|e| self.io_errors.push(("write", e.kind(), e.raw_os_error())))?;
        let count = maximum.min(buffer.len());
        self.output.extend_from_slice(&buffer[..count]);
        Ok(count)
    }

    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.read_timeouts.push(timeout);
        self.read_timeout_results.pop_front().unwrap_or(Ok(())).inspect_err(|e| self.io_errors.push(("read_timeout", e.kind(), e.raw_os_error())))
    }

    fn set_write_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.write_timeouts.push(timeout);
        self.write_timeout_results.pop_front().unwrap_or(Ok(())).inspect_err(|e| self.io_errors.push(("write_timeout", e.kind(), e.raw_os_error())))
    }
}

struct ScriptedClock {
    times: VecDeque<Instant>,
    last: Instant,
}

impl ScriptedClock {
    fn fixed(now: Instant) -> Self {
        Self {
            times: VecDeque::new(),
            last: now,
        }
    }

    fn sequence(times: impl IntoIterator<Item = Instant>) -> Self {
        let times: VecDeque<_> = times.into_iter().collect();
        let last = *times.front().expect("clock sequence must not be empty");
        Self { times, last }
    }
}

impl HandshakeClock for ScriptedClock {
    fn now(&mut self) -> Instant {
        if let Some(now) = self.times.pop_front() {
            self.last = now;
        }
        self.last
    }
}

fn drive_scripted(
    io: &mut ScriptedIo,
    plan: &weneed_config_adapter::SocksInboundPlan,
    deadline: Instant,
    cancellation: &CancellationToken,
    clock: &mut ScriptedClock,
) -> Result<PendingSocksConnect, SocksHandshakeIoError> {
    drive_socks_handshake(
        io,
        plan,
        deadline,
        Duration::from_millis(10),
        cancellation,
        clock,
    )
}

#[test]
fn executor_completes_fragmented_reads_and_suffix_only_partial_writes() {
    let inbound = no_auth_inbound();
    let plan = inbound.socks().unwrap();
    let mut wire = vec![5, 1, 0, 5, 1, 0, 3, 3, b'a', b'b', b'c', 0, 80];
    wire.extend_from_slice(b"payload");
    let mut io = ScriptedIo::with_input(&wire);
    io.read_results = VecDeque::from([Ok(1), Ok(2), Ok(usize::MAX)]);
    io.write_results = VecDeque::from([Ok(1), Ok(1)]);
    let start = Instant::now();
    let mut clock = ScriptedClock::fixed(start);

    let pending = drive_scripted(
        &mut io,
        plan,
        start + Duration::from_secs(1),
        &CancellationToken::new(),
        &mut clock,
    )
    .unwrap();
    assert_eq!(io.output, [5, 0]);
    assert_eq!(pending.initial_payload(), b"payload");
    assert_eq!(io.read_timeouts.last(), Some(&None));
    assert_eq!(io.write_timeouts.last(), Some(&None));
}

#[test]
fn executor_never_replays_a_response_after_a_failed_partial_write() {
    let inbound = no_auth_inbound();
    let plan = inbound.socks().unwrap();
    let mut io = ScriptedIo::with_input(&[5, 1, 0]);
    io.write_results = VecDeque::from([
        Ok(1),
        Err(io::Error::new(io::ErrorKind::BrokenPipe, "not exposed")),
    ]);
    let start = Instant::now();
    let error = drive_scripted(
        &mut io,
        plan,
        start + Duration::from_secs(1),
        &CancellationToken::new(),
        &mut ScriptedClock::fixed(start),
    )
    .unwrap_err();
    assert_eq!(io.output, [5]);
    assert_eq!(
        error,
        SocksHandshakeIoError::Write {
            phase: SocksHandshakeResponsePhase::Method,
            committed: 1,
            kind: io::ErrorKind::BrokenPipe,
        }
    );
    assert!(!format!("{error}").contains("not exposed"));
}

#[test]
fn executor_orders_method_reply_before_a_pipelined_request_error() {
    let inbound = no_auth_inbound();
    let plan = inbound.socks().unwrap();
    let mut io = ScriptedIo::with_input(&[5, 1, 0, 5, 2, 0, 1]);
    let start = Instant::now();
    let error = drive_scripted(
        &mut io,
        plan,
        start + Duration::from_secs(1),
        &CancellationToken::new(),
        &mut ScriptedClock::fixed(start),
    )
    .unwrap_err();
    assert_eq!(io.output, [5, 0]);
    assert_eq!(
        error,
        SocksHandshakeIoError::Machine(SocksHandshakeError::ConnectRejected {
            wire: SocksWireError::UnsupportedCommand { command: 2 },
            reply: SocksReplyCode::CommandNotSupported,
        })
    );
}

#[test]
fn executor_classifies_early_eof_cancellation_and_absolute_deadline() {
    let inbound = no_auth_inbound();
    let plan = inbound.socks().unwrap();
    let start = Instant::now();

    let eof = drive_scripted(
        &mut ScriptedIo::default(),
        plan,
        start + Duration::from_secs(1),
        &CancellationToken::new(),
        &mut ScriptedClock::fixed(start),
    )
    .unwrap_err();
    assert_eq!(eof, SocksHandshakeIoError::UnexpectedEof);

    let cancellation = CancellationToken::new();
    let mut cancelled_io = ScriptedIo {
        cancel_on_read: Some(cancellation.clone()),
        ..ScriptedIo::default()
    };
    cancelled_io
        .read_results
        .push_back(Err(io::Error::new(io::ErrorKind::TimedOut, "poll timeout")));
    let cancelled = drive_scripted(
        &mut cancelled_io,
        plan,
        start + Duration::from_secs(1),
        &cancellation,
        &mut ScriptedClock::fixed(start),
    )
    .unwrap_err();
    assert_eq!(cancelled, SocksHandshakeIoError::Cancelled);

    let mut deadline_io = ScriptedIo::default();
    deadline_io
        .read_results
        .push_back(Err(io::Error::new(io::ErrorKind::TimedOut, "poll timeout")));
    let deadline = start + Duration::from_millis(5);
    let mut deadline_clock =
        ScriptedClock::sequence([start, start, start + Duration::from_millis(6)]);
    let timed_out = drive_scripted(
        &mut deadline_io,
        plan,
        deadline,
        &CancellationToken::new(),
        &mut deadline_clock,
    )
    .unwrap_err();
    assert_eq!(timed_out, SocksHandshakeIoError::DeadlineExceeded);
}

#[test]
fn executor_policy_rejects_zero_or_refresh_prone_budgets() {
    assert_eq!(
        SocksHandshakePolicy::new(Duration::ZERO, Duration::from_millis(1)),
        Err(SocksHandshakePolicyError::ZeroTimeout)
    );
    assert_eq!(
        SocksHandshakePolicy::new(Duration::from_secs(1), Duration::ZERO),
        Err(SocksHandshakePolicyError::ZeroPollInterval)
    );
    assert_eq!(
        SocksHandshakePolicy::new(Duration::from_millis(1), Duration::from_millis(2)),
        Err(SocksHandshakePolicyError::PollIntervalExceedsTimeout)
    );
    let policy =
        SocksHandshakePolicy::new(Duration::from_secs(2), Duration::from_millis(10)).unwrap();
    assert_eq!(policy.timeout(), Duration::from_secs(2));
    assert_eq!(policy.poll_interval(), Duration::from_millis(10));
}

mod frontend_error_tests {
    use super::*;

    #[test]
    fn fatal_method_write_timeout_preserves_partial_commit_and_has_no_retry() {
        for kind in [io::ErrorKind::TimedOut, io::ErrorKind::WouldBlock] {
            let inbound = no_auth_inbound();
            let mut io = ScriptedIo::with_input(&[5, 1, 0]);
            #[cfg(windows)]
            let error = io::Error::from_raw_os_error(if kind == io::ErrorKind::TimedOut {
                10060
            } else {
                10035
            });
            #[cfg(not(windows))]
            let error = io::Error::from(kind);
            let raw = error.raw_os_error();
            assert_eq!(error.kind(), kind);
            io.write_results = VecDeque::from([Ok(1), Err(error), Ok(1)]);
            let start = Instant::now();
            let error = drive_socks_handshake(
                &mut io,
                inbound.socks().unwrap(),
                start + Duration::from_secs(1),
                Duration::from_millis(10),
                &CancellationToken::new(),
                &mut ScriptedClock::fixed(start),
            )
            .unwrap_err();
            assert_eq!(
                error,
                SocksHandshakeIoError::Write {
                    phase: SocksHandshakeResponsePhase::Method,
                    committed: 1,
                    kind
                }
            );
            assert_eq!(io.output, [5]);
            assert_eq!(io.write_results.len(), 1, "fatal timeout must not retry");
            assert_eq!(io.io_errors, [("write", kind, raw)]);
        }
    }

    #[test]
    fn connect_read_records_native_source_after_noauth_and_skips_soft_poll() {
        let inbound = no_auth_inbound();
        let mut io = ScriptedIo::with_input(&[5, 1, 0]);
        let error = io::Error::from_raw_os_error(10054);
        let kind = error.kind();
        io.read_results = VecDeque::from([
            Ok(3),
            Err(io::Error::from(io::ErrorKind::TimedOut)),
            Err(error),
        ]);
        let start = Instant::now();
        let error = drive_socks_handshake(
            &mut io,
            inbound.socks().unwrap(),
            start + Duration::from_secs(1),
            Duration::from_millis(10),
            &CancellationToken::new(),
            &mut ScriptedClock::fixed(start),
        )
        .unwrap_err();
        assert_eq!(error, SocksHandshakeIoError::Read { kind });
        assert_eq!(io.output, [5, 0]);
        assert_eq!(io.io_errors, [("read", io::ErrorKind::TimedOut, None), ("read", kind, Some(10054))]);
        assert!(io.read_results.is_empty());

    }

    #[test]
    fn clear_timeout_sources_preserve_both_calls_and_original_read_precedence() {
        let inbound = no_auth_inbound();
        let mut io = ScriptedIo::with_input(&[5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 80]);
        let read_error = io::Error::from_raw_os_error(10022);
        let read_kind = read_error.kind();
        io.read_timeout_results = VecDeque::from([Ok(()), Err(read_error)]);
        io.write_timeout_results =
            VecDeque::from([Ok(()), Err(io::Error::from_raw_os_error(10038))]);
        let start = Instant::now();
        let error = drive_socks_handshake(
            &mut io,
            inbound.socks().unwrap(),
            start + Duration::from_secs(1),
            Duration::from_millis(10),
            &CancellationToken::new(),
            &mut ScriptedClock::fixed(start),
        )
        .unwrap_err();
        assert_eq!(
            error,
            SocksHandshakeIoError::TimeoutControl {
                operation: SocksHandshakeTimeoutOperation::ClearRead,
                kind: read_kind
            }
        );
        assert_eq!(io.read_timeouts.last(), Some(&None));
        assert_eq!(io.write_timeouts.last(), Some(&None));
        assert_eq!(io.io_errors, [
            ("read_timeout", read_kind, Some(10022)),
            ("write_timeout", io::Error::from_raw_os_error(10038).kind(), Some(10038)),
        ]);

    }
}
