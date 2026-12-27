// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Per-datagram local write completion for both outbound mux protocols.
//! The caller's deadline surrounds submission and the receipt. Only an
//! abandoned physical frame gets a bounded chance to finish in the driver.

use super::MUX_DRAIN_LIMIT;
use crate::TcpDispatchError;
use std::io;
use tokio::sync::{mpsc, oneshot};
use weneed_protocols::udp_hooks::UdpDispatchError;
use weneed_reality_server_flight::CancellationToken;
use weneed_vless_wire::Destination;

pub(crate) struct Datagram {
    pub(super) target: Destination,
    pub(super) payload: Vec<u8>,
    pub(super) completion: Completion,
}

// A completion is single-use and never travels over the wire.
pub(super) struct Completion(oneshot::Sender<Result<(), io::ErrorKind>>);

pub(super) enum WriteFailure {
    Transport(io::Error),
    Abandoned(io::ErrorKind),
}

impl Completion {
    pub(super) async fn write(
        self,
        operation: impl Future<Output = io::Result<()>>,
    ) -> io::Result<()> {
        self.deliver(operation)
            .await
            .map_err(|failure| match failure {
                WriteFailure::Transport(error) => error,
                WriteFailure::Abandoned(kind) => kind.into(),
            })
    }

    pub(super) async fn deliver(
        self,
        operation: impl Future<Output = io::Result<()>>,
    ) -> Result<(), WriteFailure> {
        let mut reply = self.0;
        if reply.is_closed() {
            // The request was withdrawn while it was still queued.
            return Ok(());
        }
        tokio::pin!(operation);
        let outcome = tokio::select! {
            biased;
            result = &mut operation => result,
            () = reply.closed() => {
                // Never restart a partially written frame. On a shared wire
                // finish the original operation or fail the carrier closed.
                return tokio::time::timeout(MUX_DRAIN_LIMIT,operation)
                    .await.map_err(|_|WriteFailure::Abandoned(io::ErrorKind::TimedOut))?
                    .map_err(|error|WriteFailure::Abandoned(error.kind()));
            }
        };
        let status = outcome.as_ref().copied().map_err(io::Error::kind);
        if reply.send(status).is_err() {
            // The caller left after the write started. Its logical flow
            // has already been revoked. Only the wire result matters here.
        }
        outcome.map_err(WriteFailure::Transport)
    }
}

// Dropping a send after dispatch can leave an ambiguous write. Fence that
// logical flow, including its return path, without revoking sibling streams.
struct Pending<'a> {
    cancel: &'a CancellationToken,
    committed: bool,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.cancel.cancel();
        }
    }
}

pub(super) async fn submit<T>(
    queue: &mpsc::Sender<T>,
    cancel: &CancellationToken,
    request: impl FnOnce(Completion) -> T,
) -> Result<(), UdpDispatchError> {
    let cancelled = || UdpDispatchError::Dispatch(TcpDispatchError::Cancelled);
    let broken = || UdpDispatchError::Io(io::ErrorKind::BrokenPipe);
    // A cancelled capacity wait has not submitted anything. It must not
    // poison an otherwise reusable association.
    let permit = tokio::select! {
        biased;
        () = cancel.cancelled() => return Err(cancelled()),
        slot = queue.reserve() => slot.map_err(|_|broken())?,
    };
    if cancel.is_cancelled() {
        return Err(cancelled());
    }
    let (report, receipt) = oneshot::channel();
    let mut pending = Pending {
        cancel,
        committed: false,
    };
    permit.send(request(Completion(report)));
    tokio::select! {
        biased;
        result = receipt => result.map_err(|_|broken())?.map_err(UdpDispatchError::Io)?,
        () = cancel.cancelled() => return Err(cancelled()),
    }
    if cancel.is_cancelled() {
        return Err(cancelled());
    }
    pending.committed = true;
    Ok(())
}
