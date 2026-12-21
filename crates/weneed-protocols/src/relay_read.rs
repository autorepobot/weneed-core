// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Gather only bytes available in the current poll. The relay owns the
//! output buffer and finishes its writes before reading again. A blocked
//! writer therefore leaves subsequent fragments in the transport.

use crate::SocksRelayDirection;
use crate::connection_policy::PolicyRateLimiter;
use std::future::poll_fn;
use std::io;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, ReadBuf};

/// Aligned reads for the downlink. A response header can consume space in
/// the first write only. Later reads use the ordinary payload budget.
#[derive(Clone, Copy, Debug, Default)]
pub struct DownlinkBudget {
    preferred: Option<NonZeroUsize>,
    opening: Option<NonZeroUsize>,
}

impl From<Option<usize>> for DownlinkBudget {
    fn from(chunk: Option<usize>) -> Self {
        Self {
            preferred: chunk.and_then(NonZeroUsize::new),
            opening: None,
        }
    }
}

impl DownlinkBudget {
    /// Bound the first read if the opening write carries additional framing.
    #[must_use]
    pub fn prefixed(opening: usize, steady: usize) -> Self {
        Self {
            preferred: NonZeroUsize::new(steady),
            opening: NonZeroUsize::new(opening).filter(|n| n.get() < steady),
        }
    }

    pub(crate) fn preferred(self) -> Option<usize> {
        self.preferred.map(NonZeroUsize::get)
    }

    pub(crate) fn next_limit(&mut self, capacity: usize) -> usize {
        self.opening
            .take()
            .map_or(capacity, |size| size.get().min(capacity))
    }
}

/// At the relay, even a full-sized TLS record provides a useful goal.
/// Prefer the carrier's payload size if it has already deducted framing.
pub(crate) fn payload_goal<T: weneed_platform_net::RecordPlaintextBudget + ?Sized>(
    carrier: &T,
) -> Option<usize> {
    carrier
        .preferred_write_chunk()
        .or_else(|| carrier.effective_max_plaintext())
}

// A full default frame takes twelve 1,400-byte reads. Bound the work even
// for an always-ready source that returns just one byte at a time.
const MAX_READS: usize = 16;

#[derive(Default)]
pub(crate) struct RelayRead {
    chunk: Option<NonZeroUsize>,
    pacing: Option<(SocksRelayDirection, Arc<PolicyRateLimiter>)>,
    // An extra poll can observe a one-shot error or EOF. Preserve the
    // original error (including typed cancellation) behind the prefix.
    terminal: Option<io::Result<()>>,
}

impl RelayRead {
    pub(crate) fn set_pacing(
        &mut self,
        direction: SocksRelayDirection,
        limiter: Option<&Arc<PolicyRateLimiter>>,
    ) {
        self.pacing = limiter.map(|limit| (direction, Arc::clone(limit)));
    }

    // Account buckets survive policy changes, even when set to zero.
    // Consult only this direction, and only before taking extra input.
    // Charging the resulting bytes remains the caller's responsibility.
    fn paced(&self) -> bool {
        self.pacing
            .as_ref()
            .is_some_and(|(direction, limit)| match direction {
                SocksRelayDirection::Uplink => limit.has_upload_limit(),
                SocksRelayDirection::Downlink => limit.has_download_limit(),
            })
    }

    pub(crate) fn align(&mut self, chunk: Option<usize>) {
        self.chunk = chunk.and_then(NonZeroUsize::new);
    }

    pub(crate) async fn read<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        reader: &mut R,
        dst: &mut [u8],
    ) -> io::Result<usize> {
        poll_fn(|cx| self.poll_read(reader, dst, cx, || false)).await
    }

    pub(crate) fn poll_read<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        reader: &mut R,
        dst: &mut [u8],
        cx: &mut Context<'_>,
        stop_additional: impl Fn() -> bool,
    ) -> Poll<io::Result<usize>> {
        if dst.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(result) = self.terminal.take() {
            return Poll::Ready(result.map(|()| 0));
        }
        let mut filled = 0;
        let mut end = dst.len();
        for _ in 0..MAX_READS {
            // A successful source poll can itself trigger carrier close.
            // Preserve ownership of that prefix and stop admitting bytes.
            if filled != 0 && stop_additional() {
                break;
            }
            let Some(rest) = dst.get_mut(filled..end) else {
                break;
            };
            let mut buffer = ReadBuf::new(rest);
            match Pin::new(&mut *reader).poll_read(cx, &mut buffer) {
                Poll::Pending if filled == 0 => return Poll::Pending,
                Poll::Pending => break,
                Poll::Ready(Ok(())) if !buffer.filled().is_empty() => {}
                Poll::Ready(result) if filled == 0 => return Poll::Ready(result.map(|()| 0)),
                Poll::Ready(result) => {
                    self.terminal = Some(result);
                    break;
                }
            }
            let first = filled == 0;
            filled += buffer.filled().len();
            if filled == end {
                break;
            }
            if first {
                let Some(chunk) = self.chunk else {
                    break;
                };
                // Never shrink the initial read. If it spans several frames
                // only try to complete the final partial frame.
                end = filled
                    .checked_next_multiple_of(chunk.get())
                    .unwrap_or(end)
                    .min(end);
                if filled == end || self.paced() {
                    break;
                }
            }
        }
        Poll::Ready(Ok(filled))
    }
}

#[cfg(test)]
mod tests;
