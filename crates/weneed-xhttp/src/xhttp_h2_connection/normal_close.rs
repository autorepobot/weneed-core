// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One original-policy absolute budget, armed by the library's real close phase.
use super::{
    ConnectionLoopFailure, ConnectionRouteRefs, FirstSettingsIo, H2HandshakeIo, RequestCompletion,
    XhttpH2ConnectionReport, abort_request_tasks, spawn_request,
};
use bytes::Bytes;
use std::{pin::Pin, sync::Arc, task::Poll, time::{Duration, Instant}};
use tokio::{io::{AsyncRead, AsyncWrite}, task::JoinSet, time::{Instant as TokioInstant, Sleep}};

pub(super) enum Failure {
    Connection(h2::Error),
    TimedOut,
}
pub(super) type Accept = Result<Option<(http::Request<h2::RecvStream>, h2::server::SendResponse<Bytes>)>, Failure>;

#[derive(Default)]
pub(super) struct Budget {
    started_at: Option<Instant>,
    deadline: Option<TokioInstant>,
}

impl Budget {
    pub(super) fn started(&self) -> bool { self.deadline.is_some() }

    pub(super) fn observe(&mut self, started: Option<Instant>, mut timer: Pin<&mut Sleep>, timeout: Duration) {
        if self.deadline.is_none() && let Some(started) = started {
            let deadline = TokioInstant::from_std(started) + timeout;
            self.deadline = Some(deadline);
            self.started_at = Some(started);
            timer.as_mut().reset(deadline);
        }
    }

    pub(super) async fn accept<IO>(
        &mut self, connection: &mut h2::server::Connection<IO, Bytes>,
        mut timer: Pin<&mut Sleep>, timeout: Duration,
    ) -> Accept
    where IO: AsyncRead + AsyncWrite + Unpin,
    {
        std::future::poll_fn(|cx| {
            // An already known expired budget forbids another network poll.
            self.observe(connection.peer_close_started_at(), timer.as_mut(), timeout);
            if self.started() && timer.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(Failure::TimedOut));
            }
            let accepted = connection.poll_accept(cx);
            // Includes pre-flush Pending, and never refreshes the stored limit.
            self.observe(connection.peer_close_started_at(), timer.as_mut(), timeout);
            match accepted {
                Poll::Ready(Some(Err(source))) => Poll::Ready(Err(Failure::Connection(source))),
                other => {
                    if self.started() && timer.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Err(Failure::TimedOut));
                    }
                    other.map(|value| match value {
                        Some(Ok((request, respond))) => Ok(Some((request, respond))),
                        Some(Err(source)) => Err(Failure::Connection(source)),
                        None => Ok(None),
                    })
                }
            }
        }).await
    }
}

async fn expired(requests: &mut JoinSet<RequestCompletion>, report: &mut XhttpH2ConnectionReport, budget: &Budget) -> ConnectionLoopFailure {
    report.drain_timeouts += 1;
    report.record_shutdown_failure("normal H2 peer close exceeded original shutdown_timeout".into());
    // No GOAWAY/PING/RST is newly queued by the connection owner after write close.
    abort_request_tasks(requests, report).await;
    let now = Instant::now();
    ConnectionLoopFailure::NormalCloseTimedOut {
        started: budget.started_at.unwrap_or(now),
        deadline: budget.deadline.map_or(now, TokioInstant::into_std),
    }
}

pub(super) async fn join_requests(
    requests: &mut JoinSet<RequestCompletion>, report: &mut XhttpH2ConnectionReport,
    mut timer: Pin<&mut Sleep>, budget: &Budget,
) -> Result<(), ConnectionLoopFailure> {
    while !requests.is_empty() {
        tokio::select! {
            biased;
            () = timer.as_mut() => return Err(expired(requests, report, budget).await),
            completed = requests.join_next() => {
                if let Some(completed) = completed { report.record_join(completed); }
            }
        }
    }
    Ok(())
}

pub(super) async fn timeout(
    requests: &mut JoinSet<RequestCompletion>, report: &mut XhttpH2ConnectionReport, budget: &Budget,
) -> ConnectionLoopFailure { expired(requests, report, budget).await }

#[allow(
    clippy::too_many_arguments,
    reason = "Normal drain forwards shutdown timers, report, and aligned H2 frame budget"
)]
pub(super) async fn drain(
    connection: &mut h2::server::Connection<FirstSettingsIo<H2HandshakeIo>, Bytes>,
    requests: &mut JoinSet<RequestCompletion>,
    routes: ConnectionRouteRefs<'_>,
    report: &mut XhttpH2ConnectionReport,
    budget: &mut Budget,
    mut timer: Pin<&mut Sleep>,
    shutdown_timeout: Duration,
    aligned_data_frame: Option<usize>,
) -> Result<(), ConnectionLoopFailure> {
    let (envelope, legacy) = routes;
    loop {
        tokio::select! {
            biased;
            accepted = budget.accept(connection, timer.as_mut(), shutdown_timeout) => match accepted {
                Err(Failure::TimedOut) => return Err(expired(requests, report, budget).await),
                Ok(None) => return join_requests(requests, report, timer.as_mut(), budget).await,
                Err(Failure::Connection(source)) => {
                    report.record_shutdown_failure(format!("XHTTP H2 normal shutdown failed: {source}"));
                    let _ = join_requests(requests, report, timer.as_mut(), budget).await;
                    return Err(ConnectionLoopFailure::Connection(source));
                }
                Ok(Some((request, respond))) => {
                    report.accepted_requests += 1;
                    spawn_request(requests, envelope.clone(), Arc::clone(legacy), (request, respond), None, aligned_data_frame,
                        #[cfg(any(test, feature = "test-support"))] report.test_reset_trace.clone());
                }
            },
            completed = requests.join_next(), if !requests.is_empty() => {
                if let Some(completed) = completed { report.record_join(completed); }
            }
        }
    }
}

#[cfg(test)]
#[path = "normal_close_budget_tests.rs"]
mod budget_tests;
