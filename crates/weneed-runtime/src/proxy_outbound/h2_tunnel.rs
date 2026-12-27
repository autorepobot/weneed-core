// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Per-CONNECT ownership. The pooled driver outlives either half, but the
//! end marker, deadline and reset belong only to the stream that owns them.

use super::{
    H2DriverHandle, ProxyStreamReader, ProxyStreamWriter, ProxyUploadReady, h2_to_io_error,
};
use crate::native_socks_transport::StreamUploadEnd;
use crate::vless_raw_io::observed;
use crate::vless_raw_state::{
    RawCounters, RawSessionFacts, VlessRawFailure, VlessRawPhase as Phase,
};
use bytes::Bytes;
use std::future::poll_fn;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::ReadBuf;
use weneed_stream_transport::h2_body::{H2BodyReader, response_preceded_reset};

pub(super) const MAX_DATA: usize = 16 * 1024;
const END_LIMIT: Duration = Duration::from_secs(5);

enum ReadState {
    Data,
    Trailers,
    Finished,
    Failed(io::ErrorKind),
}

enum EndSource {
    LocalFlush,
    PeerStop,
}

#[derive(Clone, Copy)]
enum Upload {
    Open,
    Draining(tokio::time::Instant),
    Finished(StreamUploadEnd),
    Failed(io::ErrorKind),
    Aborted,
}

pub(crate) struct ProxyH2Reader {
    body: H2BodyReader,
    state: ReadState,
    facts: Arc<RawSessionFacts>,
    counters: Arc<RawCounters>,
    _driver: Arc<H2DriverHandle>,
}

pub(crate) struct ProxyH2Writer {
    send: Option<h2::SendStream<Bytes>>,
    upload: Upload,
    pub(super) facts: Arc<RawSessionFacts>,
    counters: Arc<RawCounters>,
    pub(super) driver: Arc<H2DriverHandle>,
}

pub(super) fn tunnel(
    recv: h2::RecvStream,
    send: h2::SendStream<Bytes>,
    facts: Arc<RawSessionFacts>,
    counters: Arc<RawCounters>,
    driver: Arc<H2DriverHandle>,
    network_lease_id: Option<u64>,
) -> ProxyUploadReady {
    ProxyUploadReady {
        reader: ProxyStreamReader::H2(Box::new(ProxyH2Reader {
            body: H2BodyReader::new(recv),
            state: ReadState::Data,
            facts: Arc::clone(&facts),
            counters: Arc::clone(&counters),
            _driver: Arc::clone(&driver),
        })),
        writer: ProxyStreamWriter::H2(Box::new(ProxyH2Writer {
            send: Some(send),
            upload: Upload::Open,
            facts,
            counters,
            driver,
        })),
        network_lease_id,
    }
}

impl ProxyH2Reader {
    pub(super) async fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        match self.state {
            ReadState::Failed(kind) => return Err(kind.into()),
            ReadState::Finished => return Ok(0),
            ReadState::Data | ReadState::Trailers => {}
        }
        let result = self.receive(output).await;
        match &result {
            Ok(0) => self.state = ReadState::Finished,
            Ok(n) => self.facts.update(|s| s.payload_read_bytes += *n as u64),
            Err(error) => {
                self.state = ReadState::Failed(error.kind());
                self.facts.fail(VlessRawFailure::io(Phase::Read, error));
            }
        }
        result
    }

    async fn receive(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if matches!(self.state, ReadState::Data) {
            let mut buf = ReadBuf::new(output);
            let next = poll_fn(|cx| self.body.poll_data(cx, &mut buf));
            let count = match observed(next, &self.counters.reads).await {
                Ok(count) => count,
                Err(error) if self.body.complete_response_before_reset(&error) => return Ok(0),
                Err(error) => return Err(h2_to_io_error(&error)),
            };
            if count > 0 {
                return Ok(count);
            }
            self.state = ReadState::Trailers;
        }
        // RFC 9113 section 8.5: trailer HEADERS are not tunnel DATA.
        match poll_fn(|cx| self.body.poll_trailers(cx)).await {
            Ok(None) => Ok(0),
            Ok(Some(_)) => {
                self.facts.cancellation.cancel();
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "trailers on HTTP/2 CONNECT",
                ))
            }
            Err(error) if self.body.complete_response_before_reset(&error) => Ok(0),
            Err(error) => Err(h2_to_io_error(&error)),
        }
    }
}

impl ProxyH2Writer {
    pub(super) async fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        match self.upload {
            Upload::Open => {}
            Upload::Failed(kind) => return Err(kind.into()),
            Upload::Aborted => return Err(io::ErrorKind::Interrupted.into()),
            Upload::Draining(_) | Upload::Finished(_) => {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
        }
        if self.facts.cancellation.is_cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let result = self.send_payload(input).await;
        if let Err(error) = &result {
            self.record_failure(Phase::Write, error);
        }
        result
    }

    async fn send_payload(&mut self, input: &[u8]) -> io::Result<usize> {
        let send = self.send.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
        if let Some(error) = send.send_error() {
            return Err(h2_to_io_error(&error));
        }
        let requested = input.len().min(self.driver.data_cap.unwrap_or(MAX_DATA));
        send.reserve_capacity(requested);
        let count = loop {
            let capacity = send.capacity();
            if capacity != 0 {
                break capacity.min(requested);
            }
            let wait = observed(poll_fn(|cx| send.poll_capacity(cx)), &self.counters.writes);
            let ready = tokio::select! {
                biased;
                () = self.facts.cancellation.cancelled() => return Err(io::ErrorKind::Interrupted.into()),
                value = wait => value,
            };
            match ready {
                Some(Ok(0)) => tokio::task::yield_now().await,
                Some(Ok(available)) => break available.min(requested),
                Some(Err(error)) => return Err(h2_to_io_error(&error)),
                None => {
                    return Err(send
                        .send_error()
                        .as_ref()
                        .map_or_else(|| io::ErrorKind::BrokenPipe.into(), h2_to_io_error));
                }
            }
        };
        if self.facts.cancellation.is_cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        self.facts
            .update(|s| s.payload_write_uncertain_bytes = Some(count));
        send.send_data(Bytes::copy_from_slice(&input[..count]), false)
            .map_err(|error| h2_to_io_error(&error))?;
        self.facts.update(|s| {
            s.payload_write_accepted_bytes += count as u64;
            s.payload_write_uncertain_bytes = None;
            s.first_payload_write_at.get_or_insert_with(Instant::now);
        });
        Ok(count)
    }

    fn record_failure(&mut self, phase: Phase, error: &io::Error) {
        if error.kind() == io::ErrorKind::Interrupted && self.facts.cancellation.is_cancelled() {
            self.abort();
        } else {
            self.upload = Upload::Failed(error.kind());
            self.facts.fail(VlessRawFailure::io(phase, error));
        }
    }

    fn abort(&mut self) {
        if let Some(mut send) = self.send.take()
            && send.send_error().is_none()
        {
            send.send_reset(h2::Reason::CANCEL);
        }
        if !matches!(self.upload, Upload::Finished(_) | Upload::Failed(_)) {
            self.upload = Upload::Aborted;
        }
    }

    pub(super) async fn close(&mut self) -> io::Result<()> {
        if self.facts.cancellation.is_cancelled() {
            self.abort();
        }
        if matches!(self.upload, Upload::Aborted) {
            return Ok(());
        }
        let result = self.finish().await.map(|_| ());
        if result.is_err() {
            self.abort();
        } else {
            drop(self.send.take());
        }
        result
    }

    pub(super) async fn finish(&mut self) -> io::Result<StreamUploadEnd> {
        let deadline = match self.upload {
            Upload::Finished(end) => return Ok(end),
            Upload::Failed(kind) => return Err(kind.into()),
            Upload::Aborted => return Err(io::ErrorKind::Interrupted.into()),
            Upload::Open => tokio::time::Instant::now() + END_LIMIT,
            Upload::Draining(deadline) => deadline,
        };
        let cancelled = self.facts.cancellation.clone();
        let result = tokio::select! {
            biased;
            () = cancelled.cancelled() => Err(io::ErrorKind::Interrupted.into()),
            () = tokio::time::sleep_until(deadline) => Err(io::ErrorKind::TimedOut.into()),
            end = self.drain_end(deadline) => end,
        };
        let source = result.inspect_err(|error| self.record_failure(Phase::Shutdown, error))?;
        let at = Instant::now();
        if matches!(source, EndSource::LocalFlush) {
            self.facts
                .update(|state| state.write_shutdown_at = Some(at));
        }
        let end = StreamUploadEnd::Http2UploadClosed { at };
        self.upload = Upload::Finished(end);
        Ok(end)
    }

    async fn drain_end(&mut self, deadline: tokio::time::Instant) -> io::Result<EndSource> {
        let send = self.send.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
        if matches!(self.upload, Upload::Open) {
            if let Some(error) = send.send_error() {
                return stopped_by_peer(&error, &send.send_state());
            }
            if let Err(error) = send.send_data(Bytes::new(), true) {
                let cause = send.send_error().unwrap_or(error);
                return stopped_by_peer(&cause, &send.send_state());
            }
            // Cancellation can drop this future before the codec flushes.
            // A resumed close polls the same END, never submits it twice.
            self.upload = Upload::Draining(deadline);
        }
        let state = observed(
            poll_fn(|cx| send.poll_send_drain(cx)),
            &self.counters.shutdowns,
        )
        .await;
        if let Some(error) = send.send_error() {
            return stopped_by_peer(&error, &send.send_state());
        }
        if state.has_pending_data() || state.has_discarded_data() || state.peer_excluded_by_goaway {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        Ok(EndSource::LocalFlush)
    }
}

fn stopped_by_peer(error: &h2::Error, state: &h2::SendState) -> io::Result<EndSource> {
    if response_preceded_reset(error, state)
        && !state.peer_excluded_by_goaway
        && !state.has_pending_data()
        && !state.has_discarded_data()
    {
        return Ok(EndSource::PeerStop);
    }
    Err(h2_to_io_error(error))
}
