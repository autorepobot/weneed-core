// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One deadline covers QUIC stream credit, request writes and the optional reply.

use super::{CancellationToken, Instant, Kind, Phase, VlessRawFailure, failure};
use std::future::Future;
use std::io;

/// Quinn finishes an open send stream on drop. Until the caller owns a
/// usable relay, cancellation must instead reset only this request stream.
pub(super) struct PendingRequest<'a> {
    send: &'a mut quinn::SendStream,
    committed: bool,
}

impl<'a> PendingRequest<'a> {
    pub(super) fn new(send: &'a mut quinn::SendStream) -> Self {
        Self {
            send,
            committed: false,
        }
    }

    pub(super) async fn submit(
        mut self,
        budget: &Budget<'_>,
        recv: &mut quinn::RecvStream,
        request: &[u8],
        fast_open: bool,
    ) -> Result<bool, VlessRawFailure> {
        budget
            .wait(Phase::RequestHeader, self.send.write_all(request))
            .await?
            .map_err(|error| VlessRawFailure::io(Phase::RequestHeader, &error.into()))?;
        if !fast_open {
            let (ok, _) = budget
                .wait(Phase::ResponseHeader, super::read_tcp_response(recv))
                .await?
                .map_err(|error| VlessRawFailure::io(Phase::ResponseHeader, &error))?;
            if !ok {
                return Err(failure(
                    Phase::ResponseHeader,
                    Kind::Io(io::ErrorKind::ConnectionRefused),
                ));
            }
        }
        // There is no further suspension before ownership is transferred.
        self.committed = true;
        Ok(!fast_open)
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

pub(super) struct Budget<'a> {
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
            () = self.caller.cancelled() => Err(failure(phase, Kind::Cancelled)),
            () = self.stopping.cancelled() => Err(failure(phase, Kind::Cancelled)),
            () = tokio::time::sleep_until(self.deadline.into()) => Err(failure(phase, Kind::Deadline)),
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
