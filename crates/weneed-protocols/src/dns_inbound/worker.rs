// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::sync::{Arc, OnceLock};
use std::thread::{self, JoinHandle};

#[cfg(feature = "tun-tcp")]
use tokio::sync::Notify;
use weneed_reality_server_flight::CancellationToken;

use crate::policy_types::AcceptStopSignal;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Exit {
    Cancelled,
    Failed,
    Panicked,
}

struct ExitGuard {
    outcome: Exit,
    published: Arc<OnceLock<Exit>>,
    accept_stop: AcceptStopSignal,
    #[cfg(feature = "tun-tcp")]
    completion: Arc<Notify>,
}

impl Drop for ExitGuard {
    fn drop(&mut self) {
        self.published.get_or_init(|| self.outcome);
        self.accept_stop.mark_stopped();
        #[cfg(feature = "tun-tcp")]
        self.completion.notify_one();
    }
}

/// Only the worker observes the parent. Joining this owner cannot cancel siblings.
pub(super) struct WorkerStop {
    parent: CancellationToken,
    local: CancellationToken,
}

impl WorkerStop {
    pub(super) async fn cancelled(&self) {
        tokio::select! {
            () = self.parent.cancelled() => {}
            () = self.local.cancelled() => {}
        }
    }
}

pub(super) struct Worker {
    local: CancellationToken,
    accept_stop: AcceptStopSignal,
    published: Arc<OnceLock<Exit>>,
    thread: Option<JoinHandle<io::Result<()>>>,
    #[cfg(feature = "tun-tcp")]
    completion: Arc<Notify>,
}

impl Worker {
    pub(super) fn spawn(
        parent: CancellationToken,
        run: impl FnOnce(WorkerStop, &AcceptStopSignal) -> io::Result<()> + Send + 'static,
    ) -> io::Result<Self> {
        let local = CancellationToken::new();
        let stop = WorkerStop {
            parent,
            local: local.clone(),
        };
        let accept_stop = AcceptStopSignal::new();
        let published = Arc::new(OnceLock::new());
        #[cfg(feature = "tun-tcp")]
        let completion = Arc::new(Notify::new());
        let guard = ExitGuard {
            outcome: Exit::Panicked,
            published: Arc::clone(&published),
            accept_stop: accept_stop.clone(),
            #[cfg(feature = "tun-tcp")]
            completion: Arc::clone(&completion),
        };
        let thread = thread::Builder::new()
            .name("weneed-dns-ingress".into())
            .spawn(move || {
                let mut guard = guard;
                // Only cancellation followed by a clean drain returns success.
                let result = run(stop, &guard.accept_stop);
                guard.outcome = if result.is_ok() {
                    Exit::Cancelled
                } else {
                    Exit::Failed
                };
                result
            })?;
        Ok(Self {
            local,
            accept_stop,
            published,
            thread: Some(thread),
            #[cfg(feature = "tun-tcp")]
            completion,
        })
    }

    pub(super) fn stop_accepting_handle(&self) -> impl Fn() + Send + Sync + 'static + use<> {
        let signal = self.accept_stop.clone();
        let published = Arc::clone(&self.published);
        move || signal.trigger_and_wait(|| published.get().is_some())
    }

    pub(super) fn failed(&self) -> bool {
        matches!(self.published.get(), Some(Exit::Failed | Exit::Panicked))
    }

    #[cfg(feature = "tun-tcp")]
    pub(super) async fn wait_finished(&mut self) {
        // The single TUN waiter can be dropped and polled again by select!.
        if self.published.get().is_none() {
            self.completion.notified().await;
        }
    }

    pub(super) fn join(&mut self) -> io::Result<()> {
        self.local.cancel();
        match self.thread.take() {
            Some(worker) => worker
                .join()
                .map_err(|_| io::Error::other("DNS listener thread panicked"))?,
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::task::JoinSet;

    fn run<F: Future>(future: F) -> F::Output {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("DNS worker test runtime");
        runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(30), future)
                .await
                .expect("DNS worker did not converge")
        })
    }

    #[test]
    fn local_shutdown_does_not_cancel_parent_or_siblings() {
        let parent = CancellationToken::new();
        let mut worker = Worker::spawn(parent.clone(), |stop, _| {
            run(stop.cancelled());
            Ok(())
        })
        .expect("spawn DNS worker");
        worker.join().expect("local shutdown");
        assert!(!parent.is_cancelled());
        assert_eq!(worker.published.get(), Some(&Exit::Cancelled));
        assert!(!worker.failed());
    }

    #[test]
    fn cancellation_preserves_listener_drain_errors() {
        let parent = CancellationToken::new();
        let mut worker = Worker::spawn(parent.clone(), |stop, _| {
            run(async {
                let closing = CancellationToken::new();
                let listener = closing.clone();
                let mut tasks = JoinSet::new();
                tasks.spawn(async move {
                    listener.cancelled().await;
                    Err(io::Error::from(io::ErrorKind::BrokenPipe))
                });
                super::super::supervise_listeners(tasks, &stop, closing, Duration::from_secs(20))
                    .await
            })
        })
        .expect("spawn draining worker");
        parent.cancel();
        let error = worker
            .join()
            .expect_err("drain failure must survive cancellation");
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert!(worker.failed());
    }

    #[cfg(feature = "tun-tcp")]
    #[test]
    fn tun_completion_observes_published_outcome_even_on_unwind() {
        for expected in [Exit::Cancelled, Exit::Failed, Exit::Panicked] {
            let parent = CancellationToken::new();
            let mut worker = Worker::spawn(parent.clone(), move |stop, _| {
                run(stop.cancelled());
                match expected {
                    Exit::Cancelled => Ok(()),
                    Exit::Failed => Err(io::Error::other("injected listener error")),
                    Exit::Panicked => panic!("injected DNS worker panic"),
                }
            })
            .expect("spawn DNS worker");
            parent.cancel();
            run(worker.wait_finished());
            assert_eq!(worker.published.get(), Some(&expected));
            assert_eq!(worker.failed(), expected != Exit::Cancelled);
            assert_eq!(worker.join().is_ok(), expected == Exit::Cancelled);
        }
    }
}
