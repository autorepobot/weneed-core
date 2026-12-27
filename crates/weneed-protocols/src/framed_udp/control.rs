// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Cancellation and response completion shared by native UDP and `PacketAddr`.

use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;

use crate::connection_policy::AdmittedPolicySession;
use crate::udp_hooks::submission::admission::WriteAdmission;
use crate::{SocksRelayDirection, SocksRelayOperation, SocksSessionError, TcpDispatchError};

pub(crate) struct DatagramControl {
    admission: Arc<WriteAdmission>,
}

impl DatagramControl {
    pub(crate) fn new(
        session: &CancellationToken,
        account: Option<&CancellationToken>,
        kick: &CancellationToken,
        policy: Option<&AdmittedPolicySession>,
    ) -> Self {
        Self {
            admission: Arc::new(WriteAdmission::new(
                session,
                account,
                kick,
                policy.map(AdmittedPolicySession::watch),
            )),
        }
    }

    pub(super) fn admission(&self) -> &Arc<WriteAdmission> {
        &self.admission
    }

    /// Include the work done inside each select arm in the cancellation boundary.
    pub(super) async fn run<T>(&self, work: impl Future<Output = T>) -> Option<T> {
        tokio::select! {
            biased;
            () = self.admission.cancelled() => None,
            result = work => Some(result),
        }
    }

    // A receive operation can withdraw the session in the very poll that
    // produces a packet. The outer select has already checked its tokens.
    pub(super) fn check_admission(&self) -> Result<(), SocksSessionError> {
        if self.admission.revoked() {
            return Err(SocksSessionError::Dispatch(TcpDispatchError::Cancelled));
        }
        Ok(())
    }

    pub(crate) async fn establish<T>(
        &self,
        handshake: impl Future<Output = Result<T, SocksSessionError>>,
        deadline: Instant,
    ) -> Result<Option<T>, SocksSessionError> {
        let establish = async {
            let expired = || SocksSessionError::Dispatch(TcpDispatchError::DeadlineExceeded);
            if Instant::now() >= deadline {
                return Err(expired());
            }
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(deadline.into()) => Err(expired()),
                result = handshake => result,
            }
        };
        self.run(establish).await.transpose()
    }

    /// Revocation drops pending bytes and the stream together. Only a normal
    /// relay end can initiate an orderly protocol terminal and transport shutdown.
    pub(crate) async fn finish(
        &self,
        shutdown: impl Future<Output = io::Result<()>>,
        relay: Option<Result<(), SocksSessionError>>,
    ) -> Result<bool, SocksSessionError> {
        let Some(result) = relay else {
            return Ok(false);
        };
        if matches!(
            result,
            Err(SocksSessionError::Dispatch(
                TcpDispatchError::Cancelled
                    | TcpDispatchError::Platform(crate::PlatformNetworkError::Cancelled)
            ))
        ) && self.admission.revoked()
        {
            return Ok(false);
        }
        result?;
        // Match the raw stream writer's shutdown budget. This deadline covers
        // the remaining encoded bytes, the terminal frame and the carrier.
        let close = tokio::time::timeout(Duration::from_secs(5), shutdown);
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

/// A selected send continues to observe the original idle boundary. If
/// the peer stalls after accepting a prefix, fail the association and
/// leave the partially submitted packet alone.
pub(super) async fn transfer<T>(
    deadline: Option<tokio::time::Instant>,
    send: impl Future<Output = T>,
) -> Result<T, SocksSessionError> {
    let Some(at) = deadline else { return Ok(send.await) };
    tokio::time::timeout_at(at, send).await
        .map_err(|_| SocksSessionError::Dispatch(TcpDispatchError::DeadlineExceeded))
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
mod admission_tests;
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncWrite, AsyncWriteExt as _};
    use std::future::poll_fn;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    #[tokio::test(start_paused = true)]
    async fn a_pending_reply_is_still_bounded_after_accepting_its_prefix() {
        let (mut writer, mut peer) = tokio::io::duplex(1);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let result = transfer(Some(deadline), writer.write_all(b"ab")).await;
        assert!(matches!(result, Err(SocksSessionError::Dispatch(TcpDispatchError::DeadlineExceeded))));
        drop(writer);
        let mut observed = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut peer, &mut observed).await.expect("wire");
        assert_eq!(observed, b"a");
    }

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
            let control = DatagramControl::new(&tokens[0], Some(&tokens[1]), &tokens[2], None);
            let mut stream = PausedClose::default();
            let mut close = Box::pin(control.finish(stream.shutdown(), Some(Ok(()))));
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
                    .finish(stream.shutdown(), None)
                    .await
                    .expect("aborted relay")
            );
            assert_eq!(stream.polls, 1);
        }
    }

    #[tokio::test]
    async fn failed_response_writes_are_not_retried_during_shutdown() {
        let token = CancellationToken::new();
        let control = DatagramControl::new(&token, Some(&token), &token, None);
        let mut stream = PausedClose::default();
        let failed = Some(Err(write_failure(&io::ErrorKind::BrokenPipe.into())));
        assert!(matches!(
            control.finish(stream.shutdown(), failed).await,
            Err(SocksSessionError::RelayIo {
                direction: SocksRelayDirection::Downlink,
                operation: SocksRelayOperation::Write,
                kind: io::ErrorKind::BrokenPipe,
            })
        ));
        assert_eq!(stream.polls, 0);
    }
}
