// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! QUIC stream credit and setup share the caller's deadline and cancellation.
//! Dropping a half-written request must not send a normal FIN.

use crate::vless_raw_state::{
    VlessRawFailure, VlessRawFailureKind as Kind, VlessRawPhase as Phase,
};
use std::time::Instant;
use weneed_reality_server_flight::CancellationToken;

/// Quinn finishes an open send stream on drop. Until the caller owns a
/// usable relay, cancellation must instead reset only this request stream.
pub(crate) struct PendingRequest<'a> {
    send: &'a mut quinn::SendStream,
    committed: bool,
}

impl<'a> PendingRequest<'a> {
    pub(crate) fn new(send: &'a mut quinn::SendStream) -> Self {
        Self {
            send,
            committed: false,
        }
    }

    pub(crate) async fn write_header(
        &mut self,
        budget: &Budget<'_>,
        request: &[u8],
    ) -> Result<(), VlessRawFailure> {
        budget
            .wait(Phase::RequestHeader, self.send.write_all(request))
            .await?
            .map_err(|error| VlessRawFailure::io(Phase::RequestHeader, &error.into()))
    }

    pub(crate) fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for PendingRequest<'_> {
    fn drop(&mut self) {
        if !self.committed {
            // ClosedStream means the stream has already been retired.
            let _already_closed = self.send.reset(0u32.into()).err();
        }
    }
}

pub(crate) struct Budget<'a> {
    pub deadline: Instant,
    pub caller: &'a CancellationToken,
    pub stopping: &'a CancellationToken,
}

impl Budget<'_> {
    pub async fn wait<T>(
        &self,
        phase: Phase,
        operation: impl Future<Output = T>,
    ) -> Result<T, VlessRawFailure> {
        tokio::select! {
            biased;
            () = self.caller.cancelled() => Err(VlessRawFailure::new(phase, Kind::Cancelled)),
            () = self.stopping.cancelled() => Err(VlessRawFailure::new(phase, Kind::Cancelled)),
            () = tokio::time::sleep_until(self.deadline.into()) => Err(VlessRawFailure::new(phase, Kind::Deadline)),
            value = operation => Ok(value),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::{pending, ready};
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn exhausted_stream_credit_and_response_share_one_deadline() {
        let budget = Budget {
            deadline: Instant::now() + Duration::from_secs(60),
            caller: &CancellationToken::new(),
            stopping: &CancellationToken::new(),
        };
        let error = budget
            .wait(Phase::Connect, pending::<()>())
            .await
            .expect_err("no QUIC stream credit");
        assert_eq!((error.phase, error.kind), (Phase::Connect, Kind::Deadline));
        let error = budget
            .wait(Phase::ResponseHeader, ready(()))
            .await
            .expect_err("expired budget cannot be renewed by a later phase");
        assert_eq!(
            (error.phase, error.kind),
            (Phase::ResponseHeader, Kind::Deadline)
        );
    }

    #[tokio::test]
    async fn cancellation_preempts_request_and_pool_shutdown_preempts_open() {
        for stop_pool in [false, true] {
            let budget = Budget {
                deadline: Instant::now() + Duration::from_secs(60),
                caller: &CancellationToken::new(),
                stopping: &CancellationToken::new(),
            };
            let phase = if stop_pool {
                budget.stopping.cancel();
                Phase::Connect
            } else {
                budget.caller.cancel();
                Phase::RequestHeader
            };
            let error = budget.wait(phase, ready(())).await.expect_err("cancelled");
            assert_eq!((error.phase, error.kind), (phase, Kind::Cancelled));
        }
    }
}
