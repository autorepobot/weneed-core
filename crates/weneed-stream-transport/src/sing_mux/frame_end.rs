// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! An inbound frame can be interrupted before any substream exists. Retain
//! its first failure independently of the accept queue and the flow table.
use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, ReadBuf};

#[derive(Clone, Default)]
pub(super) struct InputEnd(Option<Arc<OnceLock<io::ErrorKind>>>);

impl InputEnd {
    pub(super) fn tracked() -> Self {
        Self(Some(Arc::default()))
    }

    pub(super) fn failure(&self) -> Option<io::ErrorKind> {
        self.0.as_deref().and_then(OnceLock::get).copied()
    }

    pub(super) fn fail(&self, kind: io::ErrorKind) {
        if let Some(first) = &self.0 {
            first.get_or_init(|| kind);
        }
    }

    pub(super) fn reader<R>(&self, inner: R) -> FrameInput<R> {
        FrameInput {
            inner,
            end: self.clone(),
            partial: false,
        }
    }
}

/// Progress lives in the reader task. Cancelling the decoder while waiting
/// for a frame suffix must not turn the missing bytes into a clean EOF.
pub(super) struct FrameInput<R> {
    inner: R,
    end: InputEnd,
    partial: bool,
}

impl<R> FrameInput<R> {
    pub(super) fn decoded<T>(&mut self, result: io::Result<T>) -> io::Result<T> {
        if let Err(error) = &result
            && (self.partial
                || matches!(
                    error.kind(),
                    io::ErrorKind::InvalidData
                        | io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::ConnectionReset
                ))
        {
            self.end.fail(error.kind());
        }
        self.partial = false;
        result
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for FrameInput<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = output.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, output);
        self.partial |= output.filled().len() > before;
        result
    }
}

impl<R> Drop for FrameInput<R> {
    fn drop(&mut self) {
        if self.partial {
            self.end.fail(io::ErrorKind::UnexpectedEof);
        }
    }
}
