// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A split POST may reply only after the GET has finished. Only the
//! second completed half may wait for that reply and own its timer.
//! Explicit datagram teardown can take over the read half's pending work.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::time::Sleep;

/// A terminated association may still receive an in-flight POST reply.
/// This grace is part of the final response budget on every HTTP version.
#[cfg(feature = "udp-relay")]
pub(crate) const DATAGRAM_GET_GRACE: Duration = Duration::from_millis(250);

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum Half {
    Upload,
    Download,
}

#[derive(Default)]
pub(crate) struct FinalResponse {
    waiting: Option<(Half, Pin<Box<Sleep>>)>,
    #[cfg(feature = "udp-relay")]
    datagram: Option<Box<DatagramEnd>>,
}

#[cfg(feature = "udp-relay")]
#[derive(Default)]
struct DatagramEnd {
    reader: Option<std::task::Waker>,
    closing: bool,
    grace: Option<Pin<Box<Sleep>>>,
}

#[cfg(feature = "udp-relay")]
impl FinalResponse {
    pub(crate) fn observe_reader(&mut self, cx: &Context<'_>, pending: bool) {
        if pending {
            let state = self.datagram.get_or_insert_with(Box::default);
            if state.reader.as_ref().is_none_or(|reader| !reader.will_wake(cx.waker())) {
                state.reader = Some(cx.waker().clone());
            }
        } else if let Some(state) = self.datagram.as_mut() {
            state.reader = None;
        }
    }

    /// Only a whole-association close can reclaim a lost read poll. A
    /// directional shutdown still leaves the download fully operational.
    pub(crate) fn take_upload(&mut self, session: &crate::vless_raw_io::XhttpSessionMetadata) {
        if !session.split_datagram().is_some_and(crate::CancellationToken::is_cancelled) {
            return;
        }
        let state = self.datagram.get_or_insert_with(Box::default);
        state.closing = true;
        if let Some((owner, _)) = &mut self.waiting {
            *owner = Half::Upload;
        }
        if let Some(reader) = state.reader.take() {
            reader.wake();
        }
    }

    /// A held GET may itself prevent the server from finishing a POST.
    /// Withdrawing only that stream is never an acknowledgement. The
    /// original POST deadline below remains in force across the handoff.
    pub(crate) fn release_get(&mut self, cx: &mut Context<'_>, settled: bool) -> bool {
        let Some(state) = &mut self.datagram else { return false };
        if !state.closing {
            return false;
        }
        if settled {
            state.grace = None;
            return true;
        }
        if self.waiting.is_none() {
            return false;
        }
        let grace = state.grace.get_or_insert_with(|| Box::pin(tokio::time::sleep(DATAGRAM_GET_GRACE)));
        if grace.as_mut().poll(cx).is_ready() {
            state.grace = None;
            return true;
        }
        false
    }
}

impl FinalResponse {
    #[cfg(feature = "udp-relay")]
    pub(crate) fn withdrawing(&self) -> bool {
        self.datagram.as_ref().is_some_and(|state| state.closing)
    }

    pub(crate) fn waiting_on_other(&self, half: Half) -> bool {
        self.waiting.as_ref().is_some_and(|(owner, _)| *owner != half)
    }

    /// Called after both HTTP directions have completed. Pending I/O and
    /// the original deadline survive a cancelled and restarted poll.
    pub(crate) fn poll(
        &mut self,
        cx: &mut Context<'_>,
        half: Half,
        reply: impl FnOnce(&mut Context<'_>) -> Poll<io::Result<()>>,
    ) -> Poll<io::Result<()>> {
        if self.waiting_on_other(half) {
            return Poll::Ready(Ok(()));
        }
        if let Some((_, deadline)) = &mut self.waiting
            && deadline.as_mut().poll(cx).is_ready()
        {
            self.waiting = None;
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        match reply(cx) {
            Poll::Ready(result) => {
                self.waiting = None;
                Poll::Ready(result)
            }
            Poll::Pending => {
                if self.waiting.is_none() {
                    let mut deadline = Box::pin(tokio::time::sleep(Duration::from_secs(3)));
                    if deadline.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
                    }
                    self.waiting = Some((half, deadline));
                }
                Poll::Pending
            }
        }
    }
}
