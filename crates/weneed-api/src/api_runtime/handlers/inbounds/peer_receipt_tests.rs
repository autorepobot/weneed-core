// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Peer control errors stay distinct from field validation and successful mutation.
use super::{
    DispatchOutcome, InboundAccountError, RuntimeMutationError, StatusCode, map_inbound_account_err,
};

#[test]
fn peer_command_failures_preserve_the_execution_boundary() {
    let cases = [
        (
            InboundAccountError::DeviceBusy,
            StatusCode::TOO_MANY_REQUESTS,
            "busy",
        ),
        (
            InboundAccountError::DeviceUnavailable,
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
        ),
        (
            InboundAccountError::DeviceRejected("peer is not installed".into()),
            StatusCode::UNPROCESSABLE_ENTITY,
            "not installed",
        ),
        (
            InboundAccountError::DeviceTimedOut,
            StatusCode::GATEWAY_TIMEOUT,
            "outcome is unknown",
        ),
        (
            InboundAccountError::DeviceReceiptLost,
            StatusCode::SERVICE_UNAVAILABLE,
            "outcome is unknown",
        ),
        (
            InboundAccountError::Validation("bad field".into()),
            StatusCode::BAD_REQUEST,
            "bad field",
        ),
    ];
    for (failure, status, detail) in cases {
        let result = map_inbound_account_err(RuntimeMutationError::Inner(failure), Vec::new());
        let DispatchOutcome::Immediate(response) = result else {
            panic!("expected an immediate management error");
        };
        assert_eq!(response.status, status);
        let body: serde_json::Value = serde_json::from_slice(&response.body).expect("JSON error");
        let message = body["error"].as_str().expect("error text");
        assert!(message.contains(detail), "{body:?}");
        assert!(body.get("ok").is_none() && body.get("configGen").is_none());
        assert!(body.get("kickedSessions").is_none());
        if detail == "outcome is unknown" {
            assert!(!message.contains("failed") && !message.contains("rolled back"));
        }
    }
}
