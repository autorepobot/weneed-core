// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Deterministic Windows handshake adapter boundary controls.

use std::collections::VecDeque;

use super::*;
use crate::socks_windows_frontend_test_support::{
    Event, ReadStep, TestClock, TestSocket, WriteStep,
};
use crate::{SocksFrontendSocketFailure, SocksFrontendSocketOperation};

struct OwnedInbound(weneed_config_adapter::CoreConfigPlan);

impl std::ops::Deref for OwnedInbound {
    type Target = weneed_config_adapter::InboundHandlerPlan;

    fn deref(&self) -> &Self::Target {
        &self.0.inbounds()[0]
    }
}

fn inbound(password: bool) -> OwnedInbound {
    OwnedInbound(
        weneed_config_adapter::parse_native_config_json(if password {
            r#"{
                "general":{"schema":{"major":1,"minor":0}},
                "inbound":[{
                    "tag":"socks-in",
                    "protocol":"socks",
                    "listen":{"address":"127.0.0.1","port":1080},
                    "settings":{"versions":["5"],"udpRelay":false,"users":[{"username":"user","password":"secret"}]}
                }],
                "outbound":[{"tag":"direct","protocol":"direct"}],
                "route":{"final":"direct"}
            }"#
        } else {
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
            }"#
        })
        .unwrap(),
    )
}

fn pipeline(password: bool) -> Vec<u8> {
    let mut bytes = if password {
        vec![
            5, 1, 2, 1, 4, b'u', b's', b'e', b'r', 6, b's', b'e', b'c', b'r', b'e', b't',
        ]
    } else {
        vec![5, 1, 0]
    };
    bytes.extend_from_slice(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 80]);
    bytes.extend_from_slice(b"application-prefix");
    bytes
}

fn run(
    socket: &mut TestSocket<'_>,
    clock: &mut TestClock,
    deadline: Instant,
    poll: Duration,
    password: bool,
) -> Result<PendingSocksConnect, SocksHandshakeIoError> {
    let plan = inbound(password);
    let cancellation = socket.cancellation;
    drive_windows_frontend_handshake(
        socket,
        plan.socks().unwrap(),
        deadline,
        poll,
        cancellation,
        clock,
    )
}

#[test]
fn windows_frontend_method_and_password_write_waits_preserve_each_suffix() {
    let cancellation = CancellationToken::new();
    let mut clock = TestClock::new();
    let deadline = clock.instant() + Duration::from_secs(1);
    let mut socket = TestSocket::new(&clock, &cancellation);
    socket.reads.push_back(ReadStep::Bytes(pipeline(true)));
    socket.writes = VecDeque::from([
        WriteStep::Error(io::ErrorKind::WouldBlock),
        WriteStep::Count(1),
        WriteStep::Error(io::ErrorKind::Interrupted),
        WriteStep::Error(io::ErrorKind::WouldBlock),
        WriteStep::Count(1),
        WriteStep::Count(1),
        WriteStep::Error(io::ErrorKind::WouldBlock),
        WriteStep::Count(1),
    ]);
    let pending = run(
        &mut socket,
        &mut clock,
        deadline,
        Duration::from_millis(1),
        true,
    )
    .unwrap();
    assert_eq!(pending.initial_payload(), b"application-prefix");
    assert_eq!(socket.output, [5, 2, 1, 0]);
    let expected: &[&[u8]] = &[&[5, 2], &[5, 2], &[2], &[2], &[2], &[1, 0], &[0], &[0]];
    assert_eq!(socket.write_offers(), expected);
    assert_eq!(socket.waits(), [Duration::from_millis(1); 3]);
    assert_eq!(socket.read_calls(), 1);
    assert!(socket.writes.is_empty());
    socket.assert_restored();
}

#[test]
fn windows_frontend_actual_timeouts_are_terminal_even_if_syscall_also_cancels_caller() {
    for write in [false, true] {
        let cancellation = CancellationToken::new();
        let mut clock = TestClock::new();
        let deadline = clock.instant() + Duration::from_secs(1);
        let mut socket = TestSocket::new(&clock, &cancellation);
        socket.cancel_on_error = true;
        if write {
            socket.reads.push_back(ReadStep::Bytes(pipeline(false)));
            socket.writes = VecDeque::from([
                WriteStep::Count(1),
                WriteStep::Error(io::ErrorKind::TimedOut),
                WriteStep::Count(1),
            ]);
        } else {
            socket.reads = VecDeque::from([
                ReadStep::Error(io::ErrorKind::TimedOut),
                ReadStep::Bytes(pipeline(false)),
            ]);
        }
        let error = run(
            &mut socket,
            &mut clock,
            deadline,
            Duration::from_millis(1),
            false,
        )
        .unwrap_err();
        assert!(cancellation.is_cancelled());
        if write {
            assert_eq!(
                error,
                SocksHandshakeIoError::Write {
                    phase: SocksHandshakeResponsePhase::Method,
                    committed: 1,
                    kind: io::ErrorKind::TimedOut,
                }
            );
            assert_eq!(socket.output, [5]);
            assert_eq!(
                socket.writes.len(),
                1,
                "real timeout must not retry the uncommitted suffix"
            );
        } else {
            assert_eq!(
                error,
                SocksHandshakeIoError::Read {
                    kind: io::ErrorKind::TimedOut
                }
            );
            assert_eq!(socket.read_calls(), 1);
            assert_eq!(socket.reads.len(), 1);
        }
        assert!(
            socket.waits().is_empty(),
            "a real timeout must not enter software waiting"
        );
        socket.assert_restored();
    }
}

#[test]
fn windows_frontend_precancelled_and_expired_entries_make_no_socket_calls() {
    for precancelled in [false, true] {
        let cancellation = CancellationToken::new();
        let mut clock = TestClock::new();
        let start = clock.instant();
        if precancelled {
            cancellation.cancel();
        }
        let mut socket = TestSocket::new(&clock, &cancellation);
        let deadline = if precancelled {
            start + Duration::from_secs(1)
        } else {
            start
        };
        let error = run(
            &mut socket,
            &mut clock,
            deadline,
            Duration::from_millis(1),
            false,
        )
        .unwrap_err();
        assert_eq!(
            error,
            if precancelled {
                SocksHandshakeIoError::Cancelled
            } else {
                SocksHandshakeIoError::DeadlineExceeded
            }
        );
        assert!(
            socket.events.is_empty(),
            "entry rejection must precede preparation and restoration syscalls"
        );
    }
}

#[test]
fn windows_frontend_software_wait_uses_original_remaining_deadline_and_stops_on_cancel() {
    for cancel in [false, true] {
        let cancellation = CancellationToken::new();
        let mut clock = TestClock::new();
        let deadline = clock.instant() + Duration::from_micros(2500);
        let mut socket = TestSocket::new(&clock, &cancellation);
        socket.cancel_on_wait = cancel;
        socket.reads = (0..4)
            .map(|_| ReadStep::Error(io::ErrorKind::WouldBlock))
            .collect();
        let error = run(
            &mut socket,
            &mut clock,
            deadline,
            Duration::from_millis(1),
            false,
        )
        .unwrap_err();
        if cancel {
            assert_eq!(error, SocksHandshakeIoError::Cancelled);
            assert_eq!(socket.waits(), [Duration::from_millis(1)]);
            assert_eq!(socket.read_calls(), 1);
        } else {
            assert_eq!(error, SocksHandshakeIoError::DeadlineExceeded);
            assert_eq!(
                socket.waits(),
                [
                    Duration::from_millis(1),
                    Duration::from_millis(1),
                    Duration::from_micros(500)
                ]
            );
            assert_eq!(socket.read_calls(), 3);
            assert_eq!(clock.instant(), deadline);
        }
        socket.assert_restored();
    }
}

#[test]
fn windows_frontend_prepare_failures_stop_io_and_restore_the_borrowed_socket() {
    for operation in [
        SocksFrontendSocketOperation::ClearReadTimeout,
        SocksFrontendSocketOperation::ClearWriteTimeout,
        SocksFrontendSocketOperation::EnterNonblocking,
    ] {
        let cancellation = CancellationToken::new();
        let mut clock = TestClock::new();
        let deadline = clock.instant() + Duration::from_secs(1);
        let mut socket = TestSocket::new(&clock, &cancellation);
        socket.failures.push((operation, 10022));
        let error = run(
            &mut socket,
            &mut clock,
            deadline,
            Duration::from_millis(1),
            false,
        )
        .unwrap_err();
        assert_eq!(
            error,
            SocksHandshakeIoError::SocketControl(SocksFrontendSocketFailure {
                operation,
                kind: io::Error::from_raw_os_error(10022).kind(),
                raw_os_error: Some(10022),
            })
        );
        assert_eq!(socket.events.last(), Some(&Event::Nonblocking(false)));
        assert_eq!(socket.read_calls(), 0);
        assert_eq!(socket.write_offers(), [] as [&[u8]; 0]);
        assert!(!socket.nonblocking);
        assert!(!socket.shutdown);
    }
}

#[test]
fn windows_frontend_restore_failure_preserves_success_cancel_hard_error_and_shutdown_failure() {
    for scenario in 0..4 {
        let cancellation = CancellationToken::new();
        let mut clock = TestClock::new();
        let deadline = clock.instant() + Duration::from_secs(1);
        let mut socket = TestSocket::new(&clock, &cancellation);
        socket
            .failures
            .push((SocksFrontendSocketOperation::RestoreBlocking, 10022));
        let expected_primary = match scenario {
            0 => {
                socket.reads.push_back(ReadStep::Bytes(pipeline(false)));
                None
            }
            1 => {
                socket
                    .reads
                    .push_back(ReadStep::Error(io::ErrorKind::WouldBlock));
                socket.cancel_on_wait = true;
                Some(SocksHandshakePrimaryFailure::Cancelled)
            }
            2 => {
                socket
                    .reads
                    .push_back(ReadStep::Error(io::ErrorKind::TimedOut));
                socket
                    .failures
                    .push((SocksFrontendSocketOperation::ShutdownBoth, 10038));
                Some(SocksHandshakePrimaryFailure::Read {
                    kind: io::ErrorKind::TimedOut,
                })
            }
            _ => {
                socket
                    .failures
                    .push((SocksFrontendSocketOperation::EnterNonblocking, 10045));
                Some(SocksHandshakePrimaryFailure::SocketControl(
                    SocksFrontendSocketFailure {
                        operation: SocksFrontendSocketOperation::EnterNonblocking,
                        kind: io::Error::from_raw_os_error(10045).kind(),
                        raw_os_error: Some(10045),
                    },
                ))
            }
        };
        let error = run(
            &mut socket,
            &mut clock,
            deadline,
            Duration::from_millis(1),
            false,
        )
        .unwrap_err();
        let SocksHandshakeIoError::SocketRestoreFailed { primary, failure } = error else {
            panic!("restoration failure was hidden: {error:?}");
        };
        assert_eq!(primary, expected_primary);
        assert_eq!(
            failure.restore.operation,
            SocksFrontendSocketOperation::RestoreBlocking
        );
        assert_eq!(failure.restore.raw_os_error, Some(10022));
        assert_eq!(
            failure
                .shutdown
                .map(|failure| (failure.operation, failure.raw_os_error)),
            if scenario == 2 {
                Some((SocksFrontendSocketOperation::ShutdownBoth, Some(10038)))
            } else {
                None
            }
        );
        assert_eq!(socket.shutdown, scenario != 2);
        assert_eq!(
            &socket.events[socket.events.len() - 2..],
            &[Event::Nonblocking(false), Event::ShutdownBoth]
        );
        assert_eq!(
            socket.failures,
            [] as [(weneed_xhttp::SocksFrontendSocketOperation, i32); 0]
        );
    }
}

#[test]
fn windows_frontend_restore_time_cannot_extend_handshake_admission_budget() {
    let cancellation = CancellationToken::new();
    let mut clock = TestClock::new();
    let deadline = clock.instant() + Duration::from_millis(5);
    let mut socket = TestSocket::new(&clock, &cancellation);
    socket.reads.push_back(ReadStep::Bytes(pipeline(false)));
    socket.advance_on_restore = Duration::from_millis(5);
    let error = run(
        &mut socket,
        &mut clock,
        deadline,
        Duration::from_millis(1),
        false,
    )
    .unwrap_err();
    assert_eq!(error, SocksHandshakeIoError::DeadlineExceeded);
    assert_eq!(socket.output, [5, 0]);
    socket.assert_restored();
}

#[test]
fn windows_frontend_separates_software_waits_from_socket_reads() {
    for fail in [false, true] {
        let cancellation = CancellationToken::new();
        let mut clock = TestClock::new();
        let start = clock.instant();
        let deadline = start + Duration::from_secs(1);
        let mut socket = TestSocket::new(&clock, &cancellation);
        socket
            .reads
            .push_back(ReadStep::Error(io::ErrorKind::WouldBlock));
        socket.reads.push_back(if fail {
            ReadStep::Error(io::ErrorKind::ConnectionReset)
        } else {
            ReadStep::Bytes(pipeline(false))
        });
        let plan = inbound(false);
        let result = drive_windows_frontend_handshake(
            &mut socket,
            plan.socks().unwrap(),
            deadline,
            Duration::from_millis(1),
            &cancellation,
            &mut clock,
        );
        assert_eq!(result.is_err(), fail);
        assert_eq!(socket.waits(), [Duration::from_millis(1)]);
        assert_eq!(socket.read_calls(), 2);
        if fail {
            assert_eq!(result.unwrap_err(), SocksHandshakeIoError::Read { kind: io::ErrorKind::ConnectionReset });
            assert!(socket.output.is_empty());
        } else {
            assert_eq!(socket.output, [5, 0]);
        }
        socket.assert_restored();
    }
}
