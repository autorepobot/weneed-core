// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Deterministic Windows CONNECT reply adapter boundary controls.

use std::collections::VecDeque;
use weneed_socks_wire::encode_connect_reply;

use super::*;
use crate::SocksFrontendSocketOperation;
use crate::socks_windows_frontend_test_support::{Event, TestClock, TestSocket, WriteStep};

fn bound() -> std::net::SocketAddr {
    "127.0.0.1:3210".parse().unwrap()
}

fn run(
    socket: &mut TestSocket<'_>,
    clock: &mut TestClock,
    deadline: Instant,
    code: SocksReplyCode,
) -> Result<FlowControl, SocksSessionError> {
    let cancellation = socket.cancellation;
    write_windows_connect_reply(
        socket,
        SocksReplyVersion::V5,
        code,
        bound(),
        deadline,
        Duration::from_millis(1),
        cancellation,
        clock,
    )
}

#[test]
fn windows_frontend_reply_waits_preserve_suffix_and_all_reply_codes() {
    for code in [
        SocksReplyCode::Succeeded,
        SocksReplyCode::ConnectionNotAllowed,
        SocksReplyCode::HostUnreachable,
    ] {
        let cancellation = CancellationToken::new();
        let mut clock = TestClock::new();
        let deadline = clock.instant() + Duration::from_secs(1);
        let mut socket = TestSocket::new(&clock, &cancellation);
        let reply = encode_connect_reply(code, bound());
        let expected = reply.as_slice();
        socket.writes = VecDeque::from([
            WriteStep::Error(io::ErrorKind::WouldBlock),
            WriteStep::Count(3),
            WriteStep::Error(io::ErrorKind::Interrupted),
            WriteStep::Error(io::ErrorKind::WouldBlock),
            WriteStep::Count(expected.len() - 3),
        ]);
        assert!(matches!(
            run(&mut socket, &mut clock, deadline, code),
            Ok(FlowControl::Complete { .. })
        ));
        assert_eq!(socket.output, expected);
        assert_eq!(
            socket.write_offers(),
            [
                expected,
                expected,
                &expected[3..],
                &expected[3..],
                &expected[3..]
            ]
        );
        assert_eq!(socket.waits(), [Duration::from_millis(1); 2]);
        assert!(socket.writes.is_empty());
        socket.assert_restored();
    }
}

#[test]
fn windows_frontend_reply_real_timeout_preserves_committed_even_when_caller_is_cancelled() {
    let code = SocksReplyCode::HostUnreachable;
    let cancellation = CancellationToken::new();
    let mut clock = TestClock::new();
    let deadline = clock.instant() + Duration::from_secs(1);
    let mut socket = TestSocket::new(&clock, &cancellation);
    socket.cancel_on_error = true;
    socket.writes = VecDeque::from([
        WriteStep::Count(3),
        WriteStep::Error(io::ErrorKind::TimedOut),
        WriteStep::Count(7),
    ]);
    assert_eq!(
        run(&mut socket, &mut clock, deadline, code),
        Err(SocksSessionError::ReplyWrite {
            code,
            committed: 3,
            kind: io::ErrorKind::TimedOut,
        })
    );
    assert!(cancellation.is_cancelled());
    assert_eq!(
        socket.output,
        &encode_connect_reply(code, bound()).as_slice()[..3]
    );
    assert_eq!(socket.writes.len(), 1);
    assert_eq!(socket.write_offers().len(), 2);
    assert_eq!(socket.waits(), [] as [std::time::Duration; 0]);
    socket.assert_restored();
}

#[test]
fn windows_frontend_reply_precancelled_or_expired_entry_does_not_prepare_socket() {
    for precancelled in [false, true] {
        let code = SocksReplyCode::ConnectionNotAllowed;
        let cancellation = CancellationToken::new();
        let mut clock = TestClock::new();
        let start = clock.instant();
        if precancelled {
            cancellation.cancel();
        }
        let deadline = if precancelled {
            start + Duration::from_secs(1)
        } else {
            start
        };
        let mut socket = TestSocket::new(&clock, &cancellation);
        let result = run(&mut socket, &mut clock, deadline, code);
        assert_eq!(
            result,
            if precancelled {
                Ok(FlowControl::Cancelled)
            } else {
                Err(SocksSessionError::ReplyDeadlineExceeded { code, committed: 0 })
            }
        );
        assert_eq!(
            socket.events,
            [] as [crate::socks_windows_frontend_test_support::Event; 0]
        );
    }
}

#[test]
fn windows_frontend_reply_software_wait_stops_at_original_deadline_or_cancel_without_replay() {
    for cancel in [false, true] {
        let code = SocksReplyCode::Succeeded;
        let cancellation = CancellationToken::new();
        let mut clock = TestClock::new();
        let deadline = clock.instant() + Duration::from_micros(2500);
        let mut socket = TestSocket::new(&clock, &cancellation);
        socket.cancel_on_wait = cancel;
        socket.writes.push_back(WriteStep::Count(3));
        socket
            .writes
            .extend((0..4).map(|_| WriteStep::Error(io::ErrorKind::WouldBlock)));
        let result = run(&mut socket, &mut clock, deadline, code);
        if cancel {
            assert_eq!(result, Ok(FlowControl::Cancelled));
            assert_eq!(socket.waits(), [Duration::from_millis(1)]);
            assert_eq!(socket.write_offers().len(), 2);
        } else {
            assert_eq!(
                result,
                Err(SocksSessionError::ReplyDeadlineExceeded { code, committed: 3 })
            );
            assert_eq!(
                socket.waits(),
                [
                    Duration::from_millis(1),
                    Duration::from_millis(1),
                    Duration::from_micros(500)
                ]
            );
            assert_eq!(socket.write_offers().len(), 4);
            assert_eq!(clock.instant(), deadline);
        }
        assert_eq!(
            socket.output,
            &encode_connect_reply(code, bound()).as_slice()[..3]
        );
        socket.assert_restored();
    }
}

#[test]
fn windows_frontend_reply_final_write_and_restore_time_do_not_extend_establishment_budget() {
    for slow_restore in [false, true] {
        let code = SocksReplyCode::Succeeded;
        let cancellation = CancellationToken::new();
        let mut clock = TestClock::new();
        let deadline = clock.instant() + Duration::from_millis(5);
        let mut socket = TestSocket::new(&clock, &cancellation);
        if slow_restore {
            socket.advance_on_restore = Duration::from_millis(5);
        } else {
            socket.advance_on_write = Duration::from_millis(5);
        }
        let expected = encode_connect_reply(code, bound());
        assert_eq!(
            run(&mut socket, &mut clock, deadline, code),
            Err(SocksSessionError::ReplyDeadlineExceeded {
                code,
                committed: expected.as_slice().len(),
            })
        );
        assert_eq!(socket.output, expected.as_slice());
        socket.assert_restored();
    }
}

#[test]
fn windows_frontend_reply_restore_failure_prevents_success_cancel_and_retains_hard_error() {
    for scenario in 0..4 {
        let code = SocksReplyCode::HostUnreachable;
        let cancellation = CancellationToken::new();
        let mut clock = TestClock::new();
        let deadline = clock.instant() + Duration::from_secs(1);
        let mut socket = TestSocket::new(&clock, &cancellation);
        socket
            .failures
            .push((SocksFrontendSocketOperation::RestoreBlocking, 10022));
        let (expected_primary, expected_committed) = match scenario {
            0 => (None, encode_connect_reply(code, bound()).as_slice().len()),
            1 => {
                socket.writes = VecDeque::from([
                    WriteStep::Count(3),
                    WriteStep::Error(io::ErrorKind::WouldBlock),
                ]);
                socket.cancel_on_wait = true;
                (Some(SocksReplyPrimaryFailure::Cancelled), 3)
            }
            2 => {
                socket.writes = VecDeque::from([
                    WriteStep::Count(3),
                    WriteStep::Error(io::ErrorKind::TimedOut),
                ]);
                socket
                    .failures
                    .push((SocksFrontendSocketOperation::ShutdownBoth, 10038));
                (
                    Some(SocksReplyPrimaryFailure::Write {
                        kind: io::ErrorKind::TimedOut,
                    }),
                    3,
                )
            }
            _ => {
                socket.writes = VecDeque::from([WriteStep::Count(3), WriteStep::Count(0)]);
                (Some(SocksReplyPrimaryFailure::WriteZero), 3)
            }
        };
        let result = run(&mut socket, &mut clock, deadline, code);
        let Err(SocksSessionError::ReplySocketRestoreFailed {
            code: actual_code,
            committed,
            primary,
            failure,
        }) = result
        else {
            panic!("restoration failure was hidden: {result:?}");
        };
        assert_eq!(actual_code, code);
        assert_eq!(committed, expected_committed);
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
fn windows_frontend_reply_mode_entry_failure_keeps_code_committed_and_native_kind() {
    let code = SocksReplyCode::ConnectionNotAllowed;
    let cancellation = CancellationToken::new();
    let mut clock = TestClock::new();
    let deadline = clock.instant() + Duration::from_secs(1);
    let mut socket = TestSocket::new(&clock, &cancellation);
    socket
        .failures
        .push((SocksFrontendSocketOperation::EnterNonblocking, 10045));
    let result = run(&mut socket, &mut clock, deadline, code);
    let Err(SocksSessionError::ReplySocketControl {
        code: actual_code,
        committed,
        failure,
    }) = result
    else {
        panic!("preparation failure was hidden: {result:?}");
    };
    assert_eq!(actual_code, code);
    assert_eq!(committed, 0);
    assert_eq!(
        failure.operation,
        SocksFrontendSocketOperation::EnterNonblocking
    );
    assert_eq!(failure.raw_os_error, Some(10045));
    assert_eq!(failure.kind, io::Error::from_raw_os_error(10045).kind());
    assert_eq!(socket.output, [] as [u8; 0]);
    assert_eq!(socket.write_offers(), [] as [&[u8]; 0]);
    socket.assert_restored();
}
