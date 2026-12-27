// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Ownership of an established bidirectional QUIC stream's upload. The
//! protocol supplies the lifetime lease and the observation for a local FIN.

use crate::native_socks_transport::{
    CaptureNativeWrite, NativeSocksWrite, NativeStreamingWrite, StreamUploadEnd,
};
use crate::socks_raw_async_session::AsyncRawSocksSessionReport;
use crate::vless_raw_io::observed;
use crate::vless_raw_state::{RawCounters, RawSessionFacts, VlessRawFailure, VlessRawPhase};
use std::future::poll_fn;
use std::io;
use std::sync::Arc;
use std::task::Poll;
use std::time::Instant;

#[derive(Clone, Copy)]
enum Upload {
    Open,
    Finished(StreamUploadEnd),
    Failed(io::ErrorKind),
    Aborted,
}

pub struct QuicStreamWriter {
    send: quinn::SendStream,
    id: String,
    facts: Arc<RawSessionFacts>,
    counters: Arc<RawCounters>,
    end: fn(Instant) -> StreamUploadEnd,
    upload: Upload,
    // Drop the send handle before releasing the last connection slot.
    // The paired reader holds the other share of this existing allocation.
    _lease: Arc<dyn Send + Sync>,
}

impl QuicStreamWriter {
    pub(crate) fn new(
        send: quinn::SendStream,
        id: String,
        facts: Arc<RawSessionFacts>,
        counters: Arc<RawCounters>,
        lease: Arc<dyn Send + Sync>,
        end: fn(Instant) -> StreamUploadEnd,
    ) -> Self {
        Self {
            send,
            id,
            facts,
            counters,
            end,
            upload: Upload::Open,
            _lease: lease,
        }
    }

    fn fail(&mut self, phase: VlessRawPhase, error: quinn::WriteError) -> io::Error {
        if let quinn::WriteError::Stopped(code) = &error {
            // Honor the peer's stop even while the response half stays live.
            let _already_closed = self.send.reset(*code).err();
        }
        let error = io::Error::from(error);
        self.upload = Upload::Failed(error.kind());
        self.facts.fail(VlessRawFailure::io(phase, &error));
        error
    }

    fn reset_if_cancelled(&mut self) {
        if matches!(self.upload, Upload::Open) && self.facts.cancellation.is_cancelled() {
            let _already_closed = self.send.reset(0u32.into()).err();
            self.upload = Upload::Aborted;
        }
    }

    fn finish(&mut self) -> io::Result<StreamUploadEnd> {
        self.reset_if_cancelled();
        match self.upload {
            Upload::Finished(end) => return Ok(end),
            Upload::Failed(kind) => return Err(kind.into()),
            Upload::Aborted => return Err(io::ErrorKind::Interrupted.into()),
            Upload::Open => {}
        }
        if let Err(error) = self.send.finish_checked() {
            return Err(self.fail(VlessRawPhase::Shutdown, error));
        }
        let at = Instant::now();
        self.facts.update(|s| s.write_shutdown_at = Some(at));
        let end = (self.end)(at);
        self.upload = Upload::Finished(end);
        Ok(end)
    }
}

impl Drop for QuicStreamWriter {
    fn drop(&mut self) {
        // An abandoned relay must not convert a requested reset into the
        // implicit FIN performed by Quinn when the send handle is dropped.
        self.reset_if_cancelled();
    }
}

impl NativeSocksWrite for QuicStreamWriter {
    fn session_id(&self) -> Option<&str> {
        Some(&self.id)
    }

    async fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        self.reset_if_cancelled();
        match self.upload {
            Upload::Open => {}
            Upload::Failed(kind) => return Err(kind.into()),
            Upload::Finished(_) => return Err(io::ErrorKind::BrokenPipe.into()),
            Upload::Aborted => return Err(io::ErrorKind::Interrupted.into()),
        }
        let result = observed(self.send.write(input), &self.counters.writes).await;
        let count = result.map_err(|error| self.fail(VlessRawPhase::Write, error))?;
        self.facts.update(|s| {
            s.payload_write_accepted_bytes += count as u64;
            s.payload_write_uncertain_bytes = None;
            s.first_payload_write_at.get_or_insert_with(Instant::now);
        });
        Ok(count)
    }

    fn close_session(&mut self) -> impl Future<Output = io::Result<()>> + Send + '_ {
        poll_fn(|_| {
            self.reset_if_cancelled();
            Poll::Ready(if matches!(self.upload, Upload::Aborted) {
                Ok(())
            } else {
                self.finish().map(drop)
            })
        })
    }

    fn skip_graceful_close(&self) {
        self.abort_session();
    }

    fn abort_session(&self) {
        self.facts.cancellation.cancel();
    }
}

impl NativeStreamingWrite for QuicStreamWriter {
    type EndObservation = StreamUploadEnd;

    fn finish_upload(&mut self) -> impl Future<Output = io::Result<StreamUploadEnd>> + Send + '_ {
        poll_fn(|_| Poll::Ready(self.finish()))
    }
}

impl CaptureNativeWrite<QuicStreamWriter> for AsyncRawSocksSessionReport {
    fn capture_write(
        &mut self,
        writer: &QuicStreamWriter,
        admitted_at: Instant,
    ) -> Option<Instant> {
        self.capture_writer_facts(&writer.facts, admitted_at)
    }
}

#[cfg(test)]
mod tests;
