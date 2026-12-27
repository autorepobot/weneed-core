// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Local handoff from a UDP association owner to its single writer.
//! A carrier that confirms an HTTP upload needs the writer result.
//! Queue-only callers keep their existing asynchronous contract.

pub(crate) mod admission;
pub(crate) mod credit;

use super::{CancellationToken, TcpDispatchError, UdpDispatchError};
use admission::WriteAdmission;
use std::io::ErrorKind;
use std::sync::Arc;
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
    admission: Option<Arc<WriteAdmission>>,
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
        (
            Submission { bytes, receipt, admission: None },
            Receipt(pending),
        )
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
            || self.admission.as_ref().is_some_and(|watch| watch.revoked())
    }

    pub(crate) async fn write(&self, write: impl Future<Output = ResultOfSend>) -> ResultOfSend {
        let Some(watch) = &self.admission else { return write.await };
        let mut write = std::pin::pin!(write);
        // The task already listens for pool cancellation. Do not advance
        // a newly writable frame while the owner's cancellation propagates.
        std::future::poll_fn(|cx| {
            watch.check()?;
            if self.receipt.as_ref().is_some_and(oneshot::Sender::is_closed) {
                return std::task::Poll::Ready(Err(UdpDispatchError::Dispatch(
                    TcpDispatchError::Cancelled,
                )));
            }
            write.as_mut().poll(cx)
        }).await
    }
}

impl Receipt {
    pub(crate) async fn wait(mut self, cancel: &CancellationToken) -> ResultOfSend {
        self.receive(cancel).await
    }

    async fn receive(&mut self, cancel: &CancellationToken) -> ResultOfSend {
        let Some(pending) = self.0.as_mut() else { return Ok(()) };
        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled)),
            result = pending => {
                self.0 = None;
                result.unwrap_or(Err(UdpDispatchError::Io(ErrorKind::BrokenPipe)))
            }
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
