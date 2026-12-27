// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A direction that yielded completion is never polled again. The same
//! priority applies before and after the first half-close, and the two
//! deadline futures live for the entire exchange.

use super::directions::DirectionRelayError;
use super::policy_session::PolicyStop;
use crate::SocksSessionError;
use std::time::Instant;
use weneed_reality_server_flight::CancellationToken;

#[derive(Debug)]
pub(super) enum RelayExit {
    Closed,
    Cancelled(Instant),
    UploadIdleAfterResponse(Instant),
    DrainExpired,
    Failed(SocksSessionError),
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Waiting {
    Both,
    Upload,
    Download,
}

pub(super) async fn supervise(
    cancellation: &CancellationToken,
    deadline: impl Future<Output = ()>,
    policy: impl Future<Output = PolicyStop>,
    upload: impl Future<Output = Result<(), DirectionRelayError>>,
    download: impl Future<Output = Result<(), DirectionRelayError>>,
) -> RelayExit {
    let mut waiting = Waiting::Both;
    let withdrawn = cancellation.cancelled();
    tokio::pin!(withdrawn, deadline, policy, upload, download);
    loop {
        let (remaining, result) = tokio::select! {
            biased;
            () = &mut withdrawn => return RelayExit::Cancelled(Instant::now()),
            () = &mut deadline => return RelayExit::DrainExpired,
            stop = &mut policy => {
                let at = Instant::now();
                return if waiting == Waiting::Upload && stop == PolicyStop::Idle {
                    RelayExit::UploadIdleAfterResponse(at)
                } else {
                    RelayExit::Cancelled(at)
                };
            }
            result = &mut upload, if waiting != Waiting::Download => (Waiting::Download, result),
            result = &mut download, if waiting != Waiting::Upload => (Waiting::Upload, result),
        };
        match result {
            Ok(()) if waiting == Waiting::Both => waiting = remaining,
            Ok(()) => return RelayExit::Closed,
            Err(DirectionRelayError::Cancelled(_)) => return RelayExit::Cancelled(Instant::now()),
            Err(DirectionRelayError::Session(error)) => return RelayExit::Failed(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::{pending, ready};

    #[tokio::test]
    async fn completing_either_direction_keeps_the_other_result() {
        for first in [true, false] {
            let tx = async {
                if !first {
                    tokio::task::yield_now().await;
                }
                Ok(())
            };
            let rx = async {
                if first {
                    tokio::task::yield_now().await;
                }
                Ok(())
            };
            assert!(matches!(
                supervise(&CancellationToken::new(), pending(), pending(), tx, rx).await,
                RelayExit::Closed
            ));
        }
        let failed = ready(Err(DirectionRelayError::Session(
            SocksSessionError::RelayAborted,
        )));
        assert!(matches!(
            supervise(
                &CancellationToken::new(),
                pending(),
                pending(),
                ready(Ok(())),
                failed
            )
            .await,
            RelayExit::Failed(SocksSessionError::RelayAborted)
        ));
    }

    #[tokio::test]
    async fn only_an_idle_upload_after_download_completion_can_check_a_suffix() {
        for cause in [PolicyStop::Withdrawn, PolicyStop::Idle] {
            let delayed = async {
                tokio::task::yield_now().await;
                cause
            };
            let result = supervise(
                &CancellationToken::new(),
                pending(),
                delayed,
                pending(),
                ready(Ok(())),
            )
            .await;
            assert_eq!(
                matches!(result, RelayExit::UploadIdleAfterResponse(_)),
                cause == PolicyStop::Idle
            );
        }
        let after_upload = async {
            tokio::task::yield_now().await;
            PolicyStop::Idle
        };
        assert!(matches!(
            supervise(
                &CancellationToken::new(),
                pending(),
                after_upload,
                ready(Ok(())),
                pending()
            )
            .await,
            RelayExit::Cancelled(_)
        ));
    }

    #[tokio::test]
    async fn withdrawal_and_drain_deadlines_precede_ready_transfers() {
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let all_ready = |stop: CancellationToken| async move {
            supervise(
                &stop,
                ready(()),
                ready(PolicyStop::Idle),
                ready(Ok(())),
                ready(Ok(())),
            )
            .await
        };
        assert!(matches!(
            all_ready(cancelled).await,
            RelayExit::Cancelled(_)
        ));
        assert!(matches!(
            all_ready(CancellationToken::new()).await,
            RelayExit::DrainExpired
        ));
        let during_upload = CancellationToken::new();
        let finished = async {
            during_upload.cancel();
            Ok(())
        };
        assert!(matches!(
            supervise(
                &during_upload,
                pending(),
                pending(),
                finished,
                ready(Ok(()))
            )
            .await,
            RelayExit::Cancelled(_)
        ));
    }
}
