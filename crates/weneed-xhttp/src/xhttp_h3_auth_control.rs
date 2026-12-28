// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The mTLS drain owns one absolute deadline across GOAWAY, the response to
//! a racing request, and the eventual request-task join.
use super::{
    CancellationToken, ConnectionWatch, ConnectionWork, H3Error, H3Request, H3RequestFailureScope,
    H3ServerConnection, RequestTasks, ServerShared, Update, is_request_local_transport_end,
    record_connection_shutdown_failure, request_failure_scope, terminal_step,
};
use bytes::Bytes;
use std::future::Future;
use weneed_h3_transport::quinn::Connection;

#[derive(Debug)]
pub(super) enum Outcome {
    Written(Result<(), H3Error>),
    OwnerStopped,
    Auth(Update),
}

pub(super) async fn wait(
    stop: &CancellationToken,
    auth: &mut ConnectionWatch,
    write: impl Future<Output = Result<(), H3Error>>,
) -> Outcome {
    tokio::select! {
        biased;
        () = stop.cancelled() => Outcome::OwnerStopped,
        // An already completed control operation keeps its genuine result.
        result = write => Outcome::Written(result),
        update = auth.next(), if auth.draining() && auth.watching() => Outcome::Auth(update),
    }
}

pub(super) struct Controls<'a> {
    pub(super) shared: &'a ServerShared,
    pub(super) quic: &'a Connection,
    pub(super) requests: &'a mut RequestTasks,
    pub(super) work: &'a mut ConnectionWork,
    pub(super) auth: &'a mut ConnectionWatch,
}

impl Controls<'_> {
    // Only a live drain can reach a pending control operation. A host stop
    // returns ownership to the existing endpoint shutdown path.
    fn completed(&mut self, result: Outcome) -> Option<Result<(), H3Error>> {
        match result {
            Outcome::Written(result) => return Some(result),
            Outcome::Auth(Update::Revoked) => self.work.revoke(self.requests, self.quic),
            Outcome::Auth(Update::Deadline) => {
                self.work
                    .expire_drain(self.requests, self.shared, self.quic);
            }
            Outcome::OwnerStopped | Outcome::Auth(Update::Drain) => {}
        }
        None
    }

    pub(super) async fn goaway(&mut self, connection: &mut H3ServerConnection) -> bool {
        let observer = &self.shared.observer;
        let operation = async {
            terminal_step("server GOAWAY", observer, connection.send_goaway())
                .await
                .and_then(std::convert::identity)
        };
        let outcome = wait(&self.shared.stop, self.auth, operation).await;
        let Some(result) = self.completed(outcome) else {
            return false;
        };
        if let Err(error) = result {
            if !is_request_local_transport_end(&error) {
                record_connection_shutdown_failure(self.work, self.shared, self.quic, &error);
            }
            return false;
        }
        true
    }

    pub(super) async fn reject(&mut self, request: H3Request) -> bool {
        let mut response = http::Response::new(());
        *response.status_mut() = http::StatusCode::FORBIDDEN;
        response.headers_mut().insert(
            http::header::CACHE_CONTROL,
            http::HeaderValue::from_static("no-store"),
        );
        let outcome = wait(
            &self.shared.stop,
            self.auth,
            request.respond(response, Bytes::new()),
        )
        .await;
        let Some(result) = self.completed(outcome) else {
            return false;
        };
        if let Err(error) = result
            && !is_request_local_transport_end(&error)
        {
            // This stream was never admitted. Retain the normal response
            // failure scope without inventing an accepted request record.
            if request_failure_scope(&error) == H3RequestFailureScope::Connection {
                self.work.close_failed_connection(self.shared, self.quic);
                weneed_transport_core::diag_observe::note_lifecycle_event(
                    "server:mtls_rejection_error",
                    || error.to_string(),
                );
            } else {
                record_connection_shutdown_failure(self.work, self.shared, self.quic, &error);
            }
            return false;
        }
        true
    }
}

#[cfg(test)]
#[path = "unit_tests/xhttp_h3_auth_control.rs"]
mod tests;
