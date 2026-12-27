// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Legacy HTTP/2 carrier ownership. Protocols admit requests and own their
//! payloads. Only a completed peer close permits buffered uploads to drain.

use bytes::Bytes;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::task::JoinSet;
use weneed_reality_server_flight::CancellationToken;

use crate::raw_server_async_observe::RawServerAsyncObserver;
use crate::socks_async_session::AsyncSocksSessionError;
use crate::socks_raw_async_session::AsyncRawSocksSessionTermination as Termination;

pub(crate) async fn finish<IO: AsyncRead + AsyncWrite + Unpin>(
    connection: h2::server::Connection<IO, Bytes>,
    tasks: &mut JoinSet<()>,
    children: &CancellationToken,
    shutdown: &CancellationToken,
    exit: Exit,
    observer: Option<&RawServerAsyncObserver>,
) -> Result<Termination, AsyncSocksSessionError> {
    let report = retire(connection, tasks, children, shutdown, exit).await;
    if let Some(raw) = observer {
        report.record(raw);
    }
    report.result()
}

/// The standalone listener consumes the report directly. It has no outer
/// session result to propagate and must not count a translated error again.
pub(crate) async fn retire<IO: AsyncRead + AsyncWrite + Unpin>(
    mut connection: h2::server::Connection<IO, Bytes>,
    tasks: &mut JoinSet<()>,
    children: &CancellationToken,
    shutdown: &CancellationToken,
    exit: Exit,
) -> Retirement {
    if !matches!(exit, Exit::Peer) {
        children.cancel();
    }
    let mut report = Retirement::default();
    match exit {
        Exit::Peer => {
            drop(connection);
            return drain_peer_uploads(tasks, children, shutdown).await;
        }
        Exit::Local => {
            connection.disable_peer_close_wait_before_start();
            connection.abrupt_shutdown(h2::Reason::NO_ERROR);
            let close = std::future::poll_fn(|cx| connection.poll_closed(cx));
            match tokio::time::timeout(CANCEL_BUDGET, close).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => report.fail(Failure::Connection(error)),
                Err(_) => report.close_timeout = true,
            }
        }
        Exit::Connection(error) => report.fail(Failure::Connection(error)),
        Exit::Child(error) => report.fail(Failure::Child(error)),
        Exit::TimedOut => report.end = PeerDrain::TimedOut,
    }
    drop(connection);
    report.stop_children(tasks).await;
    if report.end == PeerDrain::Complete && shutdown.is_cancelled() {
        report.end = PeerDrain::Cancelled;
    }
    report
}

pub(crate) enum Exit {
    Local,
    Peer,
    Connection(h2::Error),
    Child(tokio::task::JoinError),
    TimedOut,
}

pub(crate) async fn accept<IO: AsyncRead + AsyncWrite + Unpin>(
    connection: &mut h2::server::Connection<IO, Bytes>,
) -> Result<
    (
        http::Request<h2::RecvStream>,
        h2::server::SendResponse<Bytes>,
    ),
    Exit,
> {
    use std::task::Poll;

    // Arm only when the driver enters normal close. The original timestamp
    // survives select cancellation, including a concurrent child completion.
    connection.enable_peer_close_wait();
    let mut timer = None;
    std::future::poll_fn(|cx| {
        let mut expired = |started: Option<Instant>, cx: &mut std::task::Context<'_>| {
            started.is_some_and(|at| {
                let wait = timer.get_or_insert_with(|| {
                    Box::pin(tokio::time::sleep_until(
                        (at + Duration::from_secs(5)).into(),
                    ))
                });
                wait.as_mut().poll(cx).is_ready()
            })
        };
        if expired(connection.peer_close_started_at(), cx) {
            return Poll::Ready(Err(Exit::TimedOut));
        }
        let accepted = connection.poll_accept(cx);
        if accepted.is_pending() && expired(connection.peer_close_started_at(), cx) {
            return Poll::Ready(Err(Exit::TimedOut));
        }
        accepted.map(|result| result.ok_or(Exit::Peer)?.map_err(Exit::Connection))
    })
    .await
}

const CANCEL_BUDGET: Duration = Duration::from_millis(250);

#[derive(Debug, Default, PartialEq, Eq)]
enum PeerDrain {
    #[default]
    Complete,
    Cancelled,
    TimedOut,
}

enum Failure {
    Connection(h2::Error),
    Child(tokio::task::JoinError),
}

/// Cleanup is independent of why admission ended. An owned abort is not a
/// relay error, but a real join or transport failure must remain visible.
#[derive(Default)]
#[must_use]
pub(crate) struct Retirement {
    end: PeerDrain,
    failure: Option<Failure>,
    close_timeout: bool,
    forced_reap: bool,
}

impl Retirement {
    fn fail(&mut self, failure: Failure) {
        self.failure.get_or_insert(failure);
    }

    fn result(&self) -> Result<Termination, AsyncSocksSessionError> {
        if self.failure.is_some() {
            return Err(crate::SocksSessionError::RelayAborted.into());
        }
        match self.end {
            PeerDrain::Cancelled => Ok(Termination::Cancelled),
            PeerDrain::Complete if !self.forced_reap && !self.close_timeout => {
                Ok(Termination::DirectionsClosed)
            }
            PeerDrain::Complete | PeerDrain::TimedOut => {
                Err(crate::SocksSessionError::RelayAborted.into())
            }
        }
    }

    pub(crate) fn record(&self, raw: &RawServerAsyncObserver) {
        if self.forced_reap || self.close_timeout || self.end == PeerDrain::TimedOut {
            raw.frontend_drain_timed_out();
        }
        match &self.failure {
            Some(Failure::Connection(error)) => raw.relay_failure(error.to_string()),
            Some(Failure::Child(error)) => {
                raw.relay_failure(format!("legacy HTTP/2 stream task failed: {error}"));
            }
            None => {}
        }
    }

    async fn stop_children(&mut self, tasks: &mut JoinSet<()>) {
        let cooperative = async {
            while let Some(joined) = tasks.join_next().await {
                if let Err(error) = joined {
                    self.fail(Failure::Child(error));
                }
            }
        };
        if tokio::time::timeout(CANCEL_BUDGET, cooperative)
            .await
            .is_ok()
        {
            return;
        }
        self.forced_reap = true;
        // JoinSet::shutdown discards panics. Only cancellations caused by
        // our own abort are expected here; keep a racing worker failure.
        tasks.abort_all();
        while let Some(joined) = tasks.join_next().await {
            if let Err(error) = joined
                && !error.is_cancelled()
            {
                self.fail(Failure::Child(error));
            }
        }
    }
}

async fn drain_peer_uploads(
    tasks: &mut JoinSet<()>,
    children: &CancellationToken,
    shutdown: &CancellationToken,
) -> Retirement {
    let mut report = Retirement::default();
    let grace = tokio::time::sleep(Duration::from_secs(3));
    tokio::pin!(grace);
    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => {
                report.end = PeerDrain::Cancelled;
                break;
            }
            joined = tasks.join_next() => match joined {
                None => return report,
                Some(Ok(())) => {}
                Some(Err(error)) => {
                    report.fail(Failure::Child(error));
                    break;
                }
            },
            () = &mut grace => {
                report.end = PeerDrain::TimedOut;
                break;
            }
        }
    }
    children.cancel();
    report.stop_children(tasks).await;
    report
}

pub(crate) async fn join_cancelled_children(
    tasks: &mut JoinSet<()>,
    observer: Option<&RawServerAsyncObserver>,
) -> bool {
    let mut report = Retirement::default();
    report.stop_children(tasks).await;
    if let Some(raw) = observer {
        report.record(raw);
    }
    report.result().is_ok()
}

#[cfg(test)]
mod peer_drain_tests;
