// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Task ownership for one native listener generation, including startup unwind.

use std::io;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::task::{JoinError, JoinSet};
use weneed_reality_server_flight::CancellationToken;

/// Long-lived listener and carrier tasks, separate from accepted sessions.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ListenerTaskReport {
    pub started: usize,
    pub joined: usize,
    pub panicked: usize,
    pub aborted: usize,
    pub timed_out: bool,
    pub first_io_error: Option<io::ErrorKind>,
    pub reality_pools: usize,
    pub reality_failures: usize,
    pub reverse: crate::vless_reverse::ReverseShutdown,
}

impl ListenerTaskReport {
    #[must_use]
    pub fn clean(&self) -> bool {
        !self.timed_out
            && self.started == self.joined
            && self.panicked == 0
            && self.aborted == 0
            && self.first_io_error.is_none()
            && self.reality_failures == 0
            && self.reverse.clean()
    }

    pub(super) fn join_reality(
        &mut self,
        owner: weneed_protocols::reality_server_async_cpu::RealityCpuOwner,
    ) {
        self.reality_pools += 1;
        match owner.shutdown() {
            Ok(end)
                if end.worker_alive == 0
                    && end.inflight == 0
                    && end.queued == 0
                    && end.active == 0
                    && end.panics == 0
                    && end.finished == end.submitted => {}
            Ok(_) => self.reality_failures += 1,
            Err(error) => {
                self.first_io_error.get_or_insert(error.kind());
                self.reality_failures += 1;
            }
        }
    }

    fn record(&mut self, result: Result<(), JoinError>) {
        self.joined += 1;
        if let Err(error) = result {
            self.panicked += usize::from(error.is_panic());
            self.aborted += usize::from(error.is_cancelled());
        }
    }
}

pub(super) struct ListenerTasks {
    jobs: JoinSet<()>,
    first_io_error: Arc<OnceLock<io::ErrorKind>>,
    stop: CancellationToken,
}

impl ListenerTasks {
    pub(super) fn new(stop: CancellationToken) -> Self {
        Self {
            jobs: JoinSet::new(),
            first_io_error: Arc::default(),
            stop,
        }
    }

    pub(super) fn jobs(&mut self) -> &mut JoinSet<()> {
        &mut self.jobs
    }

    pub(super) fn spawn_io(&mut self, job: impl Future<Output = io::Result<()>> + Send + 'static) {
        let stop = self.stop.clone();
        let failure = Arc::clone(&self.first_io_error);
        self.jobs.spawn(async move {
            if let Err(error) = job.await {
                failure.get_or_init(|| error.kind());
                stop.cancel();
            }
        });
    }

    pub(super) fn check(&self) -> io::Result<()> {
        match self.first_io_error.get() {
            Some(kind) => Err(io::Error::from(*kind)),
            None => Ok(()),
        }
    }

    fn abort(&mut self) {
        self.jobs.abort_all();
    }

    // JoinSet::join_next is cancel safe, including a deadline after a partial join.
    async fn join_remaining(&mut self, report: &mut ListenerTaskReport) {
        while let Some(result) = self.jobs.join_next().await {
            report.record(result);
        }
    }

    pub(super) async fn finish(mut self, remaining: Duration) -> ListenerTaskReport {
        let mut report = ListenerTaskReport {
            started: self.jobs.len(),
            ..ListenerTaskReport::default()
        };
        self.stop.cancel();
        if tokio::time::timeout(remaining, self.join_remaining(&mut report))
            .await
            .is_err()
        {
            report.timed_out = true;
            self.abort();
            self.join_remaining(&mut report).await;
        }
        report.first_io_error = self.first_io_error.get().copied();
        report
    }
}

impl Drop for ListenerTasks {
    fn drop(&mut self) {
        self.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOUND: Duration = Duration::from_secs(20);

    #[tokio::test]
    async fn deadline_after_a_completed_handle_only_reaps_the_unfinished_task() {
        let mut tasks = ListenerTasks::new(CancellationToken::new());
        let first = tasks.jobs().spawn(std::future::ready(()));
        tokio::time::timeout(BOUND, async {
            while !first.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("first handle should be ready");
        tasks.jobs().spawn(std::future::pending());
        let report = tasks.finish(Duration::ZERO).await;
        assert_eq!(report.started, 2);
        assert_eq!(report.joined, 2);
        assert_eq!(report.aborted, 1);
        assert!(report.timed_out && !report.clean(), "{report:?}");
    }

    #[tokio::test]
    async fn error_stops_other_listeners_and_survives_the_final_join() {
        let stop = CancellationToken::new();
        let mut tasks = ListenerTasks::new(stop.clone());
        let other = stop.clone();
        tasks.jobs().spawn(async move { other.cancelled().await });
        tasks.spawn_io(async { Err(io::ErrorKind::AddrNotAvailable.into()) });
        tokio::time::timeout(BOUND, stop.cancelled())
            .await
            .expect("stop signal");
        assert_eq!(
            tasks.check().expect_err("startup check").kind(),
            io::ErrorKind::AddrNotAvailable
        );
        let report = tasks.finish(BOUND).await;
        assert_eq!(report.first_io_error, Some(io::ErrorKind::AddrNotAvailable));
        assert_eq!((report.started, report.joined, report.aborted), (2, 2, 0));
        assert!(!report.clean() && !report.timed_out);
    }

    #[tokio::test]
    async fn normal_drain_joins_io_and_infallible_tasks() {
        let stop = CancellationToken::new();
        let mut tasks = ListenerTasks::new(stop.clone());
        let io_stop = stop.clone();
        tasks.spawn_io(async move {
            io_stop.cancelled().await;
            Ok(())
        });
        tasks.jobs().spawn(async move { stop.cancelled().await });
        let report = tasks.finish(BOUND).await;
        assert!(report.clean(), "{report:?}");
        assert_eq!((report.started, report.joined), (2, 2));
    }
}
