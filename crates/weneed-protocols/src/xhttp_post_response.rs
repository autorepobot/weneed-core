// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A split POST may reply only after the GET has finished. Only the
//! second completed half may wait for that reply and own its timer.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::time::Sleep;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum Half {
    Upload,
    Download,
}

#[derive(Default)]
pub(crate) struct FinalResponse {
    waiting: Option<(Half, Pin<Box<Sleep>>)>,
}

impl FinalResponse {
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
