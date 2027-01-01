// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One operation error model for HTTP and gRPC. The request language and
//! diagnostics must never determine whether a caller can retry an edit.
use super::{AdmissionError, InboundAccountError, Problem, RuntimeMutationError};
use crate::api_runtime::operations::{FailureKind, Status};
use http::StatusCode;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::api_runtime) enum RetryHint {
    RetrySame,
    RefreshState,
    Stop,
}

impl RetryHint {
    pub(in crate::api_runtime) const fn name(self) -> &'static str {
        match self {
            Self::RetrySame => "retrySame",
            Self::RefreshState => "refreshState",
            Self::Stop => "stop",
        }
    }
}

#[derive(Debug)]
pub(in crate::api_runtime) struct WriteError {
    pub http: StatusCode,
    pub grpc: &'static str,
    pub code: &'static str,
    pub message: &'static str,
    pub accepted: Option<bool>,
    pub retry: RetryHint,
    pub terminal: Option<(Status, bool)>,
    pub version: Option<(u64, bool)>,
}

impl WriteError {
    const fn new(
        http: StatusCode,
        grpc: &'static str,
        code: &'static str,
        message: &'static str,
    ) -> Self {
        Self {
            http,
            grpc,
            code,
            message,
            accepted: Some(false),
            retry: RetryHint::Stop,
            terminal: None,
            version: None,
        }
    }

    const fn without_admission(mut self) -> Self {
        self.accepted = None;
        self
    }

    const fn retry(mut self, hint: RetryHint) -> Self {
        self.retry = hint;
        self
    }

    pub(in crate::api_runtime) const fn invalid(message: &'static str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "3", "invalidPeerRequest", message)
    }

    pub(in crate::api_runtime) const fn too_large() -> Self {
        Self::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "8",
            "peerRequestTooLarge",
            "peer request too large",
        )
    }

    fn device(kind: FailureKind) -> Self {
        let (http, grpc, message) = match kind {
            FailureKind::Busy => (StatusCode::TOO_MANY_REQUESTS, "8", "WireGuard device busy"),
            FailureKind::Unavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "14",
                "WireGuard device unavailable",
            ),
            FailureKind::Superseded => (
                StatusCode::CONFLICT,
                "10",
                "WireGuard owner or generation changed",
            ),
            FailureKind::Rejected => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "9",
                "WireGuard operation rejected",
            ),
        };
        Self::new(http, grpc, kind.code(), message)
    }

    pub(in crate::api_runtime) fn failed(kind: FailureKind, detail: Option<&'static str>) -> Self {
        let mut result = Self::device(kind);
        result.accepted = Some(true);
        result.terminal = Some((Status::Failed, detail.is_some()));
        if let Some(detail) = detail {
            result.message = detail;
        }
        if kind == FailureKind::Superseded {
            result.retry = RetryHint::RefreshState;
        }
        result
    }

    /// An encoding failure cannot turn a confirmed change into a rejection.
    pub(in crate::api_runtime) fn result_unavailable() -> Self {
        let mut error = Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "13",
            "peerResultUnavailable",
            "The device confirmed the change but the reply could not be encoded",
        );
        error.accepted = Some(true);
        error.retry = RetryHint::RefreshState;
        error.terminal = Some((Status::Succeeded, true));
        error
    }

    pub(in crate::api_runtime) fn unknown(details: bool) -> Self {
        let mut result = Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "2",
            "peerOutcomeUnknown",
            "The accepted operation's outcome is unknown",
        );
        result.accepted = Some(true);
        result.retry = RetryHint::RefreshState;
        result.terminal = Some((Status::Unknown, details));
        result
    }

    fn submission(error: &InboundAccountError) -> Self {
        use InboundAccountError as Error;
        match error {
            Error::DeviceBusy => Self::device(FailureKind::Busy).retry(RetryHint::RetrySame),
            Error::DeviceUnavailable => Self::device(FailureKind::Unavailable),
            Error::PeerOwnerChanged => {
                Self::device(FailureKind::Superseded).retry(RetryHint::RefreshState)
            }
            Error::DeviceRejected(_) => Self::device(FailureKind::Rejected),
            Error::DeviceTimedOut | Error::DeviceReceiptLost => Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "2",
                "peerReceiptUnavailable",
                "Could not confirm receipt",
            )
            .without_admission()
            .retry(RetryHint::RefreshState),
            Error::EndpointNotFound(_) | Error::InboundNotFound(_) => Self::new(
                StatusCode::NOT_FOUND,
                "5",
                "endpointNotFound",
                "endpoint not found",
            ),
            Error::UserNotFound => {
                Self::new(StatusCode::NOT_FOUND, "5", "peerNotFound", "peer not found")
            }
            Error::Validation(_) => Self::invalid("invalid peer settings"),
            Error::Unsupported(_) => Self::new(
                StatusCode::BAD_REQUEST,
                "3",
                "unsupportedPeerOperation",
                "unsupported peer operation",
            ),
            Error::Conflict(_) => Self::new(
                StatusCode::CONFLICT,
                "9",
                "peerConflict",
                "peer update conflicts with existing state",
            )
            .retry(RetryHint::RefreshState),
        }
    }
}

impl From<Problem> for WriteError {
    fn from(value: Problem) -> Self {
        match value {
            Problem::Revoked => Self::new(
                StatusCode::FORBIDDEN,
                "16",
                "authorizationExpired",
                "management authorization expired",
            )
            .without_admission(),
            Problem::Forbidden => Self::new(
                StatusCode::FORBIDDEN,
                "7",
                "readOnly",
                "endpoint is readOnly",
            )
            .without_admission(),
            Problem::Invalid(message) => Self::invalid(message),
            Problem::Registration(AdmissionError::Conflict) => Self::new(
                StatusCode::CONFLICT,
                "6",
                "operationIdConflict",
                "operation ID conflicts with another request",
            ),
            Problem::Registration(AdmissionError::Full) => Self::new(
                StatusCode::TOO_MANY_REQUESTS,
                "8",
                "operationCapacityExhausted",
                "operation capacity exhausted",
            )
            .retry(RetryHint::RetrySame),
            Problem::Registration(AdmissionError::Unavailable) => Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "14",
                "operationUnavailable",
                "operation registration unavailable",
            )
            .without_admission()
            .retry(RetryHint::RefreshState),
            Problem::Submission(RuntimeMutationError::Conflict {
                config_gen,
                has_runtime_mutations,
            }) => {
                let mut error = Self::new(
                    StatusCode::CONFLICT,
                    "10",
                    "configVersionConflict",
                    "configuration version has changed",
                );
                error.version = Some((config_gen, has_runtime_mutations));
                error.retry = RetryHint::RefreshState;
                error
            }
            Problem::Submission(RuntimeMutationError::Inner(error)) => Self::submission(&error),
        }
    }
}
