// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise the actual request-error boundary without sockets or fabricated logs.

use std::{io, sync::Arc};

use weneed_h3_transport::{
    error::H3Error,
    h3::{
        error::Code,
        quic::{ConnectionErrorIncoming, StreamErrorIncoming},
    },
    quinn::{ConnectionError, TransportErrorCode},
};

use super::{
    H3RequestOperation, is_known_h3_end_code, is_request_local_transport_end, response_failure,
};

#[test]
fn request_failure_scope_distinguishes_connection_and_endpoint_errors() {
    use super::H3RequestFailureScope::{Connection, Endpoint};

    for error in [
        H3Error::Timeout("server response finish"),
        H3Error::Timeout("another operation"),
        H3Error::Io(io::Error::other("socket failure")),
    ] {
        assert_eq!(super::request_failure_scope(&error), Connection);
    }
    for error in [
        incoming(ConnectionErrorIncoming::InternalError(
            "backend invariant".to_owned(),
        )),
        incoming(ConnectionErrorIncoming::Undefined(Arc::new(
            io::Error::other("unknown backend"),
        ))),
    ] {
        assert_eq!(super::request_failure_scope(&error), Endpoint);
    }
}

fn incoming(error: ConnectionErrorIncoming) -> H3Error {
    H3Error::H3SendCompletion(StreamErrorIncoming::ConnectionErrorIncoming {
        connection_error: error,
    })
}

#[test]
fn backend_internal_error_is_retained_at_response_boundary() {
    let failed = response_failure(
        H3RequestOperation::ResponseFinish,
        incoming(ConnectionErrorIncoming::InternalError(
            "backend invariant".to_owned(),
        )),
    )
    .expect_err("an internal backend error cannot become a successful request end");
    assert_eq!(failed.operation, H3RequestOperation::ResponseFinish);
    assert!(matches!(
        failed.error,
        H3Error::H3SendCompletion(StreamErrorIncoming::ConnectionErrorIncoming {
            connection_error: ConnectionErrorIncoming::InternalError(_),
        })
    ));
    // The same HTTP/3 error code explicitly received from a peer is a remote
    // connection termination, not evidence of a fault in our own HTTP stack.
    assert!(
        response_failure(
            H3RequestOperation::ResponseFinish,
            incoming(ConnectionErrorIncoming::ApplicationClose {
                error_code: Code::H3_INTERNAL_ERROR.value(),
            }),
        )
        .is_ok()
    );
}

#[test]
fn unknown_errors_do_not_inherit_quinn_termination_semantics() {
    let errors = [
        incoming(ConnectionErrorIncoming::Undefined(Arc::new(
            io::Error::other("unknown backend"),
        ))),
        incoming(ConnectionErrorIncoming::Undefined(Arc::new(
            ConnectionError::CidsExhausted,
        ))),
        incoming(ConnectionErrorIncoming::Undefined(Arc::new(
            ConnectionError::TransportError(TransportErrorCode::INTERNAL_ERROR.into()),
        ))),
        H3Error::H3SendCompletion(StreamErrorIncoming::Unknown(Box::new(io::Error::other(
            "unknown stream",
        )))),
        H3Error::Timeout("server response finish"),
    ];
    for error in errors {
        assert!(response_failure(H3RequestOperation::ResponseFinish, error).is_err());
    }
    assert!(!is_known_h3_end_code(Code::H3_INTERNAL_ERROR));
    assert!(!is_known_h3_end_code(Code::H3_CLOSED_CRITICAL_STREAM));
    assert!(!is_known_h3_end_code(Code::from(0x1234)));
}

#[test]
fn concrete_quinn_ends_and_remote_stream_cancel_remain_request_local() {
    for error in [
        ConnectionError::LocallyClosed,
        ConnectionError::Reset,
        ConnectionError::TimedOut,
        ConnectionError::TransportError(TransportErrorCode::FLOW_CONTROL_ERROR.into()),
    ] {
        assert!(is_request_local_transport_end(&H3Error::Connection(
            error.clone()
        )));
        assert!(
            response_failure(
                H3RequestOperation::ResponseFinish,
                incoming(ConnectionErrorIncoming::Undefined(Arc::new(error))),
            )
            .is_ok()
        );
    }
    assert!(
        response_failure(
            H3RequestOperation::ResponseStop,
            H3Error::H3SendCompletion(StreamErrorIncoming::StreamTerminated {
                error_code: Code::H3_REQUEST_CANCELLED.value(),
            }),
        )
        .is_ok()
    );
    assert!(is_known_h3_end_code(Code::H3_NO_ERROR));
    assert!(is_known_h3_end_code(Code::H3_FRAME_UNEXPECTED));
}
