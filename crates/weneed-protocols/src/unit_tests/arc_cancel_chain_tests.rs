// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[test]
fn arc_wrapped_cancellation_is_classified() {
    let base_io = io::Error::new(io::ErrorKind::ConnectionAborted, RawAsyncServerCancelled);
    let shared_box = Arc::new(base_io);
    let outer_wrap = io::Error::new(io::ErrorKind::ConnectionAborted, shared_box);
    assert!(
        is_raw_async_cancellation(&outer_wrap),
        "typed cancellation marker must be found inside shared Arc io::Error payload"
    );

    let chain_wrap = io::Error::new(io::ErrorKind::ConnectionAborted, Arc::new(outer_wrap));
    assert!(
        is_raw_async_cancellation(&chain_wrap),
        "typed cancellation marker must be found inside shared Arc io::Error payload"
    );

    let hybrid_case = io::Error::other(Arc::new(io::Error::new(
        io::ErrorKind::ConnectionAborted,
        RawAsyncServerCancelled,
    )));
    assert!(
        is_raw_async_cancellation(&hybrid_case),
        "typed cancellation marker must be found inside shared Arc io::Error payload"
    );
}

#[test]
fn non_cancellation_and_direct_markers_stay_consistent() {
    let standalone_marker = RawAsyncServerCancelled;
    assert!(is_raw_async_cancellation(&standalone_marker));

    let simple_io = io::Error::other(RawAsyncServerCancelled);
    assert!(is_raw_async_cancellation(&simple_io));

    let nested_chain = io::Error::other(io::Error::other(RawAsyncServerCancelled));
    assert!(is_raw_async_cancellation(&nested_chain));

    let kind_only_err = io::Error::from(io::ErrorKind::ConnectionAborted);
    assert!(!is_raw_async_cancellation(&kind_only_err));

    let text_lookalike =
        io::Error::new(io::ErrorKind::ConnectionAborted, "WS connection cancelled");
    assert!(!is_raw_async_cancellation(&text_lookalike));

    let timeout_leaf = io::Error::new(io::ErrorKind::TimedOut, RawAsyncServerDeadline("read"));
    assert!(!is_raw_async_cancellation(&timeout_leaf));

    let plain_arc_io = io::Error::new(
        io::ErrorKind::ConnectionReset,
        Arc::new(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "socket reset by peer",
        )),
    );
    assert!(!is_raw_async_cancellation(&plain_arc_io));

    let timeout_arc_io = io::Error::new(
        io::ErrorKind::TimedOut,
        Arc::new(io::Error::new(
            io::ErrorKind::TimedOut,
            RawAsyncServerDeadline("write"),
        )),
    );
    assert!(!is_raw_async_cancellation(&timeout_arc_io));
}
