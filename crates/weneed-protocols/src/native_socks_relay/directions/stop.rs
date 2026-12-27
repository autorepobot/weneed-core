// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A response deadline governs the next input read. Only a withdrawal of
//! actual write permission can interrupt pacing for an already owned batch.

use super::{CancellationToken, UploadStopPolicy};

#[derive(Clone, Copy)]
pub(super) struct UploadStop<'a> {
    pub(super) response: Option<&'a CancellationToken>,
    pub(super) peer: Option<&'a CancellationToken>,
    pub(super) policy: UploadStopPolicy,
}

impl<'a> UploadStop<'a> {
    pub(super) fn stop_additional_reads(self) -> bool {
        self.peer.is_some_and(CancellationToken::is_cancelled)
            || (!matches!(self.policy, UploadStopPolicy::IdleAfterResponse(_))
                && self.response.is_some_and(CancellationToken::is_cancelled))
    }

    fn admission_stop(self) -> Option<&'a CancellationToken> {
        match self.policy {
            UploadStopPolicy::StopAdmissions => self.response,
            UploadStopPolicy::DrainOwned | UploadStopPolicy::IdleAfterResponse(_) => None,
        }
    }

    pub(super) fn write_withdrawn(self) -> bool {
        self.peer.is_some_and(CancellationToken::is_cancelled)
            || self
                .admission_stop()
                .is_some_and(CancellationToken::is_cancelled)
    }

    pub(super) async fn wait_for_input_stop(self) {
        if let (UploadStopPolicy::IdleAfterResponse(timeout), Some(start)) =
            (self.policy, self.response)
        {
            let idle = async {
                start.cancelled().await;
                tokio::time::sleep(timeout).await;
            };
            if let Some(peer) = self.peer {
                tokio::select! {
                    () = peer.cancelled() => {}
                    () = idle => {}
                }
            } else {
                idle.await;
            }
        } else {
            wait_either(self.response, self.peer).await;
        }
    }

    pub(super) async fn wait_for_write_stop(self) {
        wait_either(self.admission_stop(), self.peer).await;
    }
}

async fn wait_either(a: Option<&CancellationToken>, b: Option<&CancellationToken>) {
    match (a, b) {
        (Some(x), Some(y)) => tokio::select! {
            () = x.cancelled() => {}
            () = y.cancelled() => {}
        },
        (Some(one), None) | (None, Some(one)) => one.cancelled().await,
        (None, None) => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn a_response_can_stop_reads_without_revoking_writes() {
        let response = CancellationToken::new();
        let peer = CancellationToken::new();
        let stop = UploadStop {
            response: Some(&response),
            peer: Some(&peer),
            policy: UploadStopPolicy::DrainOwned,
        };
        response.cancel();
        assert!(stop.stop_additional_reads());
        assert!(!stop.write_withdrawn());
        tokio::select! {
            biased;
            () = stop.wait_for_write_stop() => panic!("response discarded owned bytes"),
            () = stop.wait_for_input_stop() => {}
        }
        peer.cancel();
        assert!(stop.write_withdrawn());
        tokio::time::timeout(Duration::from_secs(1), stop.wait_for_write_stop())
            .await
            .expect("peer withdrawal stops the write");
    }

    #[tokio::test(start_paused = true)]
    async fn an_idle_upload_limit_only_governs_waiting_for_new_input() {
        let response = CancellationToken::new();
        let stop = UploadStop {
            response: Some(&response),
            peer: None,
            policy: UploadStopPolicy::IdleAfterResponse(Duration::from_secs(5)),
        };
        response.cancel();
        let start = tokio::time::Instant::now();
        tokio::select! {
            biased;
            () = stop.wait_for_write_stop() => panic!("idle deadline interrupted a write"),
            () = stop.wait_for_input_stop() => {}
            () = tokio::time::sleep(Duration::from_secs(60)) => panic!("missing idle stop"),
        }
        assert!(start.elapsed() >= Duration::from_secs(5));
    }
}
