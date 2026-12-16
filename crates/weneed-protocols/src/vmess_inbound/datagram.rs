// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Cancellation and response completion shared by native UDP and `PacketAddr`.

use std::future::Future;
use std::io;
use std::time::{Duration, Instant};

use tokio::io::{AsyncWrite, AsyncWriteExt as _};
use weneed_reality_server_flight::CancellationToken;

use super::response::VmessServerWriteHalf;
use crate::connection_policy::{AdmittedPolicySession, AdmittedPolicyWatch};
use crate::{SocksRelayDirection, SocksRelayOperation, SocksSessionError, TcpDispatchError};

pub(super) struct DatagramControl<'a> {
    session: &'a CancellationToken,
    account: &'a CancellationToken,
    kick: &'a CancellationToken,
    policy: Option<AdmittedPolicyWatch>,
}

impl<'a> DatagramControl<'a> {
    pub(super) fn new(
        session: &'a CancellationToken,
        account: &'a CancellationToken,
        kick: &'a CancellationToken,
        policy: Option<&AdmittedPolicySession>,
    ) -> Self {
        Self {
            session,
            account,
            kick,
            policy: policy.map(AdmittedPolicySession::watch),
        }
    }

    /// Include the work done inside each select arm in the cancellation boundary.
    pub(super) async fn run<T>(&self, work: impl Future<Output = T>) -> Option<T> {
        tokio::select! {
            biased;
            () = self.session.cancelled() => None,
            () = self.account.cancelled() => None,
            () = self.kick.cancelled() => None,
            () = async {
                if let Some(policy) = &self.policy {
                    policy.wait_cancelled_or_expired().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => None,
            result = work => Some(result),
        }
    }

    pub(super) async fn send_header<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut VmessServerWriteHalf<W>,
        deadline: Instant,
    ) -> Result<bool, SocksSessionError> {
        let send = async {
            if Instant::now() >= deadline {
                return Err(TcpDispatchError::DeadlineExceeded);
            }
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(deadline.into()) => Err(TcpDispatchError::DeadlineExceeded),
                result = writer.flush_pending() => result.map_err(|error| {
                    TcpDispatchError::SessionPreparation { kind: error.kind() }
                }),
            }
        };
        self.run(send)
            .await
            .transpose()
            .map(|sent| sent.is_some())
            .map_err(SocksSessionError::Dispatch)
    }

    /// Revocation drops pending bytes and the stream together. Only a normal
    /// relay end can initiate an orderly `VMess` terminal and transport shutdown.
    pub(super) async fn finish<W: AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
        relay: Option<Result<(), SocksSessionError>>,
    ) -> Result<bool, SocksSessionError> {
        let Some(result) = relay else {
            return Ok(false);
        };
        result?;
        // Match the raw stream writer's shutdown budget. This deadline covers
        // the remaining encoded bytes, the terminal frame and the carrier.
        let close = tokio::time::timeout(Duration::from_secs(5), writer.shutdown());
        let Some(outcome) = self.run(close).await else {
            return Ok(false);
        };
        let half_close = SocksRelayOperation::HalfClose;
        outcome
            .map_err(|_| response_error(half_close, io::ErrorKind::TimedOut))?
            .map_err(|err| response_error(half_close, err.kind()))?;
        Ok(true)
    }
}

pub(super) fn read_failure(error: &io::Error) -> SocksSessionError {
    SocksSessionError::RelayIo {
        direction: SocksRelayDirection::Uplink,
        operation: SocksRelayOperation::Read,
        kind: error.kind(),
    }
}

pub(super) fn write_failure(error: &io::Error) -> SocksSessionError {
    response_error(SocksRelayOperation::Write, error.kind())
}

fn response_error(operation: SocksRelayOperation, kind: io::ErrorKind) -> SocksSessionError {
    SocksSessionError::RelayIo {
        direction: SocksRelayDirection::Downlink,
        operation,
        kind,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::poll_fn;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    #[derive(Default)]
    struct PausedClose {
        polls: usize,
    }

    impl AsyncWrite for PausedClose {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.polls += 1;
            Poll::Pending
        }
    }

    #[tokio::test]
    async fn stopping_a_datagram_session_interrupts_an_in_flight_close() {
        for index in 0..3 {
            let tokens = [
                CancellationToken::new(),
                CancellationToken::new(),
                CancellationToken::new(),
            ];
            let control = DatagramControl::new(&tokens[0], &tokens[1], &tokens[2], None);
            let mut stream = PausedClose::default();
            let mut close = Box::pin(control.finish(&mut stream, Some(Ok(()))));
            poll_fn(|cx| {
                assert!(close.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            tokens[index].cancel();
            assert!(!close.await.expect("interrupted close"));
            assert_eq!(stream.polls, 1);
            let ready = control.run(async { true }).await;
            assert_eq!(ready, None);
            assert!(
                !control
                    .finish(&mut stream, None)
                    .await
                    .expect("aborted relay")
            );
            assert_eq!(stream.polls, 1);
        }
    }

    #[tokio::test]
    async fn failed_response_writes_are_not_retried_during_shutdown() {
        let token = CancellationToken::new();
        let control = DatagramControl::new(&token, &token, &token, None);
        let mut stream = PausedClose::default();
        let failed = Some(Err(write_failure(&io::ErrorKind::BrokenPipe.into())));
        assert!(matches!(
            control.finish(&mut stream, failed).await,
            Err(SocksSessionError::RelayIo {
                direction: SocksRelayDirection::Downlink,
                operation: SocksRelayOperation::Write,
                kind: io::ErrorKind::BrokenPipe,
            })
        ));
        assert_eq!(stream.polls, 0);
    }
}
