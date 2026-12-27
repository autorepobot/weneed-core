// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Local handoff from a UDP association owner to its single writer.
//! A carrier that confirms an HTTP upload needs the writer result.
//! Queue-only callers keep their existing asynchronous contract.

use super::{CancellationToken, TcpDispatchError, UdpDispatchError};
use std::io::ErrorKind;
use tokio::sync::oneshot;

type ResultOfSend = Result<(), UdpDispatchError>;

#[derive(Clone, Copy)]
pub(crate) enum Completion {
    Queued,
    Written,
}

#[derive(Debug)]
pub(crate) struct Submission {
    pub bytes: Vec<u8>,
    receipt: Option<oneshot::Sender<ResultOfSend>>,
}

pub(crate) struct Receipt(Option<oneshot::Receiver<ResultOfSend>>);

impl Completion {
    pub(crate) fn prepare(self, bytes: Vec<u8>) -> (Submission, Receipt) {
        let (receipt, pending) = match self {
            Self::Queued => (None, None),
            Self::Written => {
                let (tx, rx) = oneshot::channel();
                (Some(tx), Some(rx))
            }
        };
        (Submission { bytes, receipt }, Receipt(pending))
    }
}

impl Submission {
    pub(crate) fn complete(self, outcome: &ResultOfSend) {
        if let Some(sender) = self.receipt {
            // The requester may have been cancelled after submission.
            // An abandoned receipt never authorizes a retry.
            drop(sender.send(outcome.clone()));
        }
    }

    pub(crate) fn abandoned(&self) -> bool {
        self.receipt.as_ref().is_some_and(oneshot::Sender::is_closed)
    }
}

impl Receipt {
    pub(crate) async fn wait(self, cancel: &CancellationToken) -> ResultOfSend {
        let Some(pending) = self.0 else { return Ok(()) };
        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled)),
            result = pending => result.unwrap_or(Err(UdpDispatchError::Io(ErrorKind::BrokenPipe))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_actual_completion_confirms_a_tracked_packet() {
        let stop = CancellationToken::new();
        let (failed, receipt) = Completion::Written.prepare(vec![1]);
        let error = Err(UdpDispatchError::Io(ErrorKind::ConnectionRefused));
        failed.complete(&error);
        assert_eq!(receipt.wait(&stop).await, error);
        let (pending, receipt) = Completion::Written.prepare(Vec::new());
        drop(pending);
        assert_eq!(receipt.wait(&stop).await, Err(UdpDispatchError::Io(ErrorKind::BrokenPipe)));
        let (queued, receipt) = Completion::Queued.prepare(Vec::new());
        receipt.wait(&stop).await.expect("queue admission");
        assert!(!queued.abandoned());
        let (pending, receipt) = Completion::Written.prepare(Vec::new());
        stop.cancel();
        assert_eq!(receipt.wait(&stop).await, Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled)));
        assert!(pending.abandoned());
    }
}
