// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! An in-memory writer with a single deterministic fault.
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::AsyncWrite;

#[derive(Default)]
pub struct WriteFault {
    pub bytes: Vec<u8>,
    fault: Option<(usize, io::ErrorKind)>,
    flush: Option<io::ErrorKind>,
}

impl WriteFault {
    #[must_use]
    pub fn after(count: usize, kind: io::ErrorKind) -> Self {
        Self {
            fault: Some((count, kind)),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn on_flush(kind: io::ErrorKind) -> Self {
        Self {
            flush: Some(kind),
            ..Self::default()
        }
    }
}

impl AsyncWrite for WriteFault {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let n = match self.fault {
            Some((at, kind)) if self.bytes.len() == at => {
                self.fault = None;
                return Poll::Ready(Err(kind.into()));
            }
            Some((at, _)) => input.len().min(at - self.bytes.len()),
            None => input.len(),
        };
        self.bytes.extend_from_slice(&input[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.flush.take().map_or(Ok(()), |kind| Err(kind.into())))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}
