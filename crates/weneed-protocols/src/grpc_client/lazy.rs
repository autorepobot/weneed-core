// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A single RPC owns its pending parent/admission future until it completes.
//! Cancelling a read/write future never releases this owner's waiter or permit.
use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use weneed_reality_server_flight::CancellationToken;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::GrpcClientPool;
use crate::grpc_transport::{GrpcDeadlineHandle, GrpcIoError, GrpcLocalTimer, GrpcStream};
use crate::vless_raw_state::RawSessionFacts;

type OpenFuture = Pin<Box<dyn Future<Output = io::Result<GrpcStream>> + Send>>;

struct Opening {
    future: OpenFuture,
    write_chunk: Option<Arc<OnceLock<usize>>>,
    deadline: Instant,
    rpc_is_first_deadline: bool,
    timer: GrpcLocalTimer,
}

/// Repeated observations keep the original error and its complete source chain.
#[derive(Debug)]
struct OpeningFailure(io::Error);
impl OpeningFailure {
    fn error(self: &Arc<Self>) -> io::Error {
        io::Error::new(self.0.kind(), Arc::clone(self))
    }
}
impl fmt::Display for OpeningFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
impl std::error::Error for OpeningFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

enum State {
    Opening(Opening),
    Ready(Box<GrpcStream>),
    Failed(Arc<OpeningFailure>),
}

/// Persistent parent connection/stream admission followed by one framed RPC.
///
/// Local deadlines end only the corresponding operation. The pending opening
/// remains here, including its current waiter and stream reservation, so a later
/// operation resumes the same attempt without replaying an accepted write.
pub struct GrpcClientIo {
    state: State,
    cancellation: CancellationToken,
    facts: Arc<RawSessionFacts>,
    deadlines: GrpcDeadlineHandle,
    scheduler: Waker,
    read_timer: GrpcLocalTimer,
    write_timer: GrpcLocalTimer,
}

impl GrpcClientIo {
    /// A split writer may outlive the lazy admission state. Never expose a
    /// guessed budget, nor retain the parent or an RPC from the query handle.
    pub(crate) fn opening_write_chunk(&mut self) -> Option<Arc<OnceLock<usize>>> {
        let State::Opening(opening) = &mut self.state else {
            return None;
        };
        Some(Arc::clone(opening.write_chunk.get_or_insert_with(Arc::default)))
    }

    #[cfg(test)]
    pub(super) fn opening_deadline_for_test(&self) -> Instant {
        let State::Opening(opening) = &self.state else {
            panic!("expected an outstanding admission");
        };
        opening.deadline
    }

    #[must_use]
    pub fn network_lease(&self) -> Option<&crate::PathLease> {
        match &self.state {
            State::Ready(stream) => stream.network_lease(),
            State::Opening(_) | State::Failed(_) => None,
        }
    }

    #[must_use]
    pub fn request_end(&self) -> Option<crate::GrpcRequestEnd> {
        match &self.state {
            State::Ready(stream) => stream.request_end(),
            State::Opening(_) | State::Failed(_) => None,
        }
    }
}

impl weneed_platform_net::RecordPlaintextBudget for GrpcClientIo {
    fn effective_max_plaintext(&self) -> Option<usize> {
        match &self.state {
            State::Ready(stream) => stream.effective_max_plaintext(),
            State::Opening(_) | State::Failed(_) => None,
        }
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        match &self.state {
            State::Ready(stream) => stream.preferred_write_chunk(),
            State::Opening(_) | State::Failed(_) => None,
        }
    }
}

impl GrpcClientIo {

    #[cfg(test)]
    pub fn new(
        pool: GrpcClientPool,
        establishment_deadline: Instant,
        cancellation: CancellationToken,
        facts: Arc<RawSessionFacts>,
        deadlines: GrpcDeadlineHandle,
    ) -> Self {
        Self::new_scoped(
            pool,
            establishment_deadline,
            cancellation,
            facts,
            deadlines,
            None,
        )
    }

    pub fn new_scoped(
        pool: GrpcClientPool,
        establishment_deadline: Instant,
        cancellation: CancellationToken,
        facts: Arc<RawSessionFacts>,
        deadlines: GrpcDeadlineHandle,
        expected_scope: Option<crate::ResolverScope>,
    ) -> Self {
        // The RPC budget starts once, when this owner is created. In particular,
        // neither a local timeout nor a resumed poll may extend grpc-timeout.
        let rpc_deadline = pool.0.policy().rpc_timeout.map_or(Ok(None), |timeout| {
            Instant::now()
                .checked_add(timeout)
                .map(Some)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "gRPC total RPC timeout overflows the monotonic clock",
                    )
                })
        });
        let state = match rpc_deadline {
            Ok(rpc_deadline) => {
                let opening_cancellation = cancellation.clone();
                State::Opening(Opening {
                    write_chunk: None,
                    future: Box::pin(async move {
                        pool.open_at_scoped(
                            establishment_deadline,
                            rpc_deadline,
                            &opening_cancellation,
                            expected_scope,
                        )
                        .await
                    }),
                    deadline: rpc_deadline.map_or(establishment_deadline, |rpc| {
                        establishment_deadline.min(rpc)
                    }),
                    rpc_is_first_deadline: rpc_deadline
                        .is_some_and(|rpc| rpc <= establishment_deadline),
                    timer: GrpcLocalTimer::default(),
                })
            }
            Err(error) => State::Failed(Arc::new(OpeningFailure(error))),
        };
        let scheduler = deadlines.io_waker();
        Self {
            state,
            cancellation,
            facts,
            deadlines,
            scheduler,
            read_timer: GrpcLocalTimer::default(),
            write_timer: GrpcLocalTimer::default(),
        }
    }

    fn fail(&mut self, error: io::Error) -> io::Error {
        let failure = Arc::new(OpeningFailure(error));
        let error = failure.error();
        // Dropping only this opening lets the pool's waiter/lease guards release
        // this RPC's references without cancelling a sibling parent's owner.
        self.state = State::Failed(failure);
        self.deadlines.wake_waiters();
        error
    }

    fn poll_ready_stream(
        &mut self,
        cx: &mut Context<'_>,
        read: bool,
    ) -> Poll<io::Result<&mut GrpcStream>> {
        enum OpeningStep {
            Ready(Box<GrpcStream>),
            Fail(io::Error),
        }

        if matches!(self.state, State::Opening(_)) {
            let timer = if read {
                &mut self.read_timer
            } else {
                &mut self.write_timer
            };
            // Register the actual direction's waiter even though the persistent
            // opening itself is polled with the common read/write scheduler below.
            let local = self.deadlines.poll_local_deadline(cx, read, timer);
            if self.cancellation.is_cancelled() {
                return Poll::Ready(Err(self.fail(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    GrpcIoError::Cancelled,
                ))));
            }
            let local_timeout = match local {
                Ok(()) => None,
                Err(error) if error.kind() == io::ErrorKind::TimedOut => Some(error),
                Err(error) => return Poll::Ready(Err(self.fail(error))),
            };

            let mut io_context = Context::from_waker(&self.scheduler);
            let step = if let State::Opening(opening) = &mut self.state {
                // A local deadline cannot hide or later revive an expired absolute
                // establishment/RPC budget, even when no opening poll is permitted.
                if opening
                    .timer
                    .expired(Some(opening.deadline), &mut io_context)
                {
                    let error = if opening.rpc_is_first_deadline {
                        io::Error::new(io::ErrorKind::TimedOut, GrpcIoError::RpcDeadline)
                    } else {
                        io::Error::new(io::ErrorKind::TimedOut, GrpcIoError::EstablishmentDeadline)
                    };
                    Some(OpeningStep::Fail(error))
                } else if let Some(error) = local_timeout {
                    // Retain the entire opening, including a partially acquired lease.
                    return Poll::Ready(Err(error));
                } else {
                    match opening.future.as_mut().poll(&mut io_context) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(error)) => Some(OpeningStep::Fail(error)),
                        Poll::Ready(Ok(stream)) => Some(OpeningStep::Ready(Box::new(stream))),
                    }
                }
            } else {
                None
            };
            match step {
                Some(OpeningStep::Fail(error)) => return Poll::Ready(Err(self.fail(error))),
                Some(OpeningStep::Ready(stream)) => {
                    let mut stream = (*stream).with_deadline_handle(self.deadlines.clone());
                    stream.observe_session(Arc::clone(&self.facts));
                    if let State::Opening(opening) = &self.state
                        && let Some(hint) = &opening.write_chunk
                        && let Some(chunk) = stream.preferred_write_chunk()
                    {
                        hint.get_or_init(|| chunk);
                    }
                    self.state = State::Ready(Box::new(stream));
                    // H2's admission future may retain only the last waker. Both
                    // logical directions must see the single state transition.
                    self.deadlines.wake_waiters();
                }
                None => {}
            }
        }

        match &mut self.state {
            State::Ready(stream) => Poll::Ready(Ok(stream)),
            State::Failed(error) => Poll::Ready(Err(error.error())),
            State::Opening(_) => Poll::Pending,
        }
    }
}

impl AsyncRead for GrpcClientIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        let stream = std::task::ready!(this.poll_ready_stream(cx, true))?;
        // The framed stream delivers already-owned data before deadlines/errors.
        // Do not impose another local check outside that stream's drain order.
        Pin::new(stream).poll_read(cx, output)
    }
}

impl AsyncWrite for GrpcClientIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let stream = std::task::ready!(this.poll_ready_stream(cx, false))?;
        Pin::new(stream).poll_write(cx, input)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let stream = std::task::ready!(this.poll_ready_stream(cx, false))?;
        Pin::new(stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let stream = std::task::ready!(this.poll_ready_stream(cx, false))?;
        // Finish-upload retains the response direction and the framed stream's
        // accepted output; cancelling this wait never abandons that output.
        Pin::new(stream).poll_shutdown(cx)
    }
}

impl Drop for GrpcClientIo {
    fn drop(&mut self) {
        // Metadata handles may outlive this IO owner. Release task wakers while
        // ordinary field drop returns only this RPC's waiter/stream resources.
        self.deadlines.detach();
    }
}

#[cfg(test)]
mod budget_tests;
