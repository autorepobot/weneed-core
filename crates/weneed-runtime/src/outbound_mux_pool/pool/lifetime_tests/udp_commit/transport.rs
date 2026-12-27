// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Intercept only the selected packet. Session setup and stream headers
//! always pass, regardless of whether the reader or the writer ran first.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;

pub(super) const DATA: &[u8] = b"packet-receipt";

#[derive(Clone, Copy, Default, Debug)]
pub(super) enum Mode {
    #[default]
    Pass,
    Reject,
    Timeout,
    BlockFlush,
}

#[derive(Default)]
struct State {
    mode: Mode,
    bytes: Vec<u8>,
    blocked: Option<Waker>,
}

#[derive(Clone, Default)]
pub(super) struct Wire {
    state: Arc<Mutex<State>>,
    changed: Arc<Notify>,
}

impl Wire {
    pub(super) fn set(&self, mode: Mode) {
        let waker = {
            let mut state = self.state.lock().expect("wire state");
            state.mode = mode;
            state.blocked.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(super) async fn blocked(&self) {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.state.lock().expect("wire state").blocked.is_some() {
                return;
            }
            changed.await;
        }
    }

    pub(super) fn copies(&self) -> usize {
        self.state
            .lock()
            .expect("wire state")
            .bytes
            .windows(DATA.len())
            .filter(|chunk| *chunk == DATA)
            .count()
    }
}

impl AsyncRead for Wire {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for Wire {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.state.lock().expect("wire state");
        if matches!(state.mode, Mode::Reject)
            && input.windows(DATA.len()).any(|chunk| chunk == DATA)
        {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        state.bytes.extend_from_slice(input);
        Poll::Ready(Ok(input.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.state.lock().expect("wire state");
        if !state.bytes.windows(DATA.len()).any(|chunk| chunk == DATA) {
            return Poll::Ready(Ok(()));
        }
        match state.mode {
            Mode::Timeout => Poll::Ready(Err(io::ErrorKind::TimedOut.into())),
            Mode::BlockFlush => {
                state.blocked = Some(cx.waker().clone());
                drop(state);
                self.changed.notify_waiters();
                Poll::Pending
            }
            _ => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}
