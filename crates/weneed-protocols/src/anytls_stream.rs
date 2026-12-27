// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One logical `AnyTLS` stream adapted to the shared native SOCKS relay.
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use tokio::sync::mpsc;

use crate::anytls_client::{AnyTlsSessionInner, UploadFin, io_error};
use crate::native_socks_transport::{
    CaptureNativeWrite, NativeSocksRead, NativeSocksWrite,
    NativeStreamingWrite, StreamingRelayReport,
};
use crate::socks_raw_async_session::AsyncRawSocksSessionReport;
use crate::vless_raw_io::VlessRawUploadEnd;
use crate::vless_raw_state::{RawCounters, RawSessionFacts};

#[derive(Clone, Copy)]
pub struct StreamTerminal {
    pub remote_fin: bool,
    pub error: Option<io::ErrorKind>,
}

/// State shared by the directional relay halves and the physical session owner.
/// Every transition is idempotent; queued inbound bytes remain readable before
/// the terminal is observed by the reader.
pub struct AnyTlsStreamControl {
    pub sid: u32,
    session: Arc<AnyTlsSessionInner>,
    pub facts: Arc<RawSessionFacts>,
    counters: Arc<RawCounters>,
    closed: AtomicBool,
    terminated: tokio::sync::Notify,
    active_released: AtomicBool,
    retirement: AtomicU8,
    fin_sent: AtomicBool,
    terminal: Mutex<Option<StreamTerminal>>,
}

impl AnyTlsStreamControl {
    pub fn new(
        sid: u32,
        session: Arc<AnyTlsSessionInner>,
        facts: Arc<RawSessionFacts>,
        counters: Arc<RawCounters>,
    ) -> Self {
        Self {
            sid,
            session,
            facts,
            counters,
            closed: AtomicBool::new(false),
            terminated: tokio::sync::Notify::new(),
            active_released: AtomicBool::new(false),
            retirement: AtomicU8::new(0),
            fin_sent: AtomicBool::new(false),
            terminal: Mutex::new(None),
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub(crate) async fn terminated(&self) {
        // Capture the notification generation before reading the flag.
        let finished = self.terminated.notified();
        if !self.is_closed() {
            finished.await;
        }
    }

    pub fn remote_closed(&self) -> bool {
        self.terminal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some_and(|terminal| terminal.remote_fin)
    }

    pub fn terminal_error(&self) -> Option<io::ErrorKind> {
        self.terminal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .and_then(|terminal| terminal.error)
    }

    pub fn try_mark_fin(&self) -> bool {
        !self.fin_sent.swap(true, Ordering::AcqRel)
    }

    pub fn mark_borrowed(&self) {
        self.retirement.store(1, Ordering::Release);
    }

    fn retire(&self, flag: u8) {
        // One atomic modification order prevents both concurrent retirements
        // from missing each other. Bit0 is the borrow, bit1 the caller, bit2 IO.
        let complete = self.retirement.fetch_or(flag, Ordering::AcqRel) | flag;
        if complete & 7 == 7 && self.retirement.fetch_and(!1, Ordering::AcqRel) & 1 != 0 {
            self.session.release_borrow(self.sid);
        }
    }

    pub fn owner_retired(&self) {
        self.retire(2);
    }

    pub fn wire_retired(&self) {
        self.retire(4);
    }

    /// Closes only this logical stream. Session-wide shutdown never synthesizes
    /// a FIN for each stream, and a received FIN never triggers a FIN reply.
    pub fn terminate(&self, remote_fin: bool, error: Option<io::ErrorKind>) {
        {
            let mut terminal = self
                .terminal
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !self.closed.load(Ordering::Acquire) {
                *terminal = Some(StreamTerminal { remote_fin, error });
                self.closed.store(true, Ordering::Release);
            }
        }
        self.terminated.notify_waiters();
        if !self.active_released.swap(true, Ordering::AcqRel) {
            self.session.stream_closed();
        }
        if remote_fin || self.session.is_closed() {
            self.wire_retired();
        }
    }
}

pub struct AnyTlsUploadReady {
    pub reader: AnyTlsStreamReader,
    pub writer: AnyTlsStreamWriter,
    network_lease_id: Option<u64>,
}

impl AnyTlsUploadReady {
    pub fn new(
        control: Arc<AnyTlsStreamControl>,
        inbound: mpsc::Receiver<Vec<u8>>,
        network_lease_id: Option<u64>,
    ) -> Self {
        let session_id = format!("anytls-{}-{}", control.session.seq(), control.sid);
        Self {
            reader: AnyTlsStreamReader {
                control: Arc::clone(&control),
                inbound,
                pending: Vec::new(),
                offset: 0,
            },
            writer: AnyTlsStreamWriter {
                control,
                session_id,
                finished_upload: None,
                half_close: false,
                closed: false,
            },
            network_lease_id,
        }
    }

    #[must_use]
    pub const fn network_lease_id(&self) -> Option<u64> {
        self.network_lease_id
    }
}

pub struct AnyTlsStreamReader {
    control: Arc<AnyTlsStreamControl>,
    inbound: mpsc::Receiver<Vec<u8>>,
    pending: Vec<u8>,
    offset: usize,
}

impl NativeSocksRead for AnyTlsStreamReader {
    async fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        loop {
            if let Some(remaining) = self.pending.get(self.offset..)
                && !remaining.is_empty()
            {
                let count = remaining.len().min(output.len());
                if let (Some(dst), Some(src)) = (output.get_mut(..count), remaining.get(..count)) {
                    dst.copy_from_slice(src);
                }
                self.offset += count;
                if self.offset == self.pending.len() {
                    self.pending.clear();
                    self.offset = 0;
                }
                self.control.facts.update(|state| {
                    state.payload_read_bytes += count as u64;
                });
                return Ok(count);
            }
            self.pending.clear();
            self.offset = 0;
            let received =
                crate::vless_raw_io::observed(self.inbound.recv(), &self.control.counters.reads)
                    .await;
            match received {
                Some(frame) if frame.is_empty() => {}
                Some(frame) => self.pending = frame,
                None => {
                    return match self.control.terminal_error() {
                        Some(kind) => Err(kind.into()),
                        None => Ok(0),
                    };
                }
            }
        }
    }
}

pub struct AnyTlsStreamWriter {
    control: Arc<AnyTlsStreamControl>,
    session_id: String,
    finished_upload: Option<VlessRawUploadEnd>,
    half_close: bool,
    closed: bool,
}

impl AnyTlsStreamWriter {
    #[cfg(test)]
    pub(crate) fn enable_half_close(&mut self) {
        self.half_close = true;
    }

    fn closed_observation(&mut self) -> VlessRawUploadEnd {
        *self
            .finished_upload
            .get_or_insert_with(|| VlessRawUploadEnd::AnyTlsStreamClosed { at: Instant::now() })
    }

    async fn send_fin(&mut self, keep_receiving: bool) -> io::Result<VlessRawUploadEnd> {
        if let Some(observation) = self.finished_upload {
            return Ok(observation);
        }
        if self.control.remote_closed()
            || self.control.is_closed()
            || self.control.session.is_closed()
        {
            return Ok(self.closed_observation());
        }
        let result = self
            .control
            .session
            .close_stream(self.control.sid, keep_receiving, &self.control.facts)
            .await;
        match result {
            Ok(UploadFin::Retired) => {
                // Removal and publication of the terminal reason are separate.
                // The reader owns the reason, including a rejected SYNACK.
                self.control.terminated().await;
                Ok(self.closed_observation())
            }
            Ok(UploadFin::Flushed(at)) => {
                let observation = if keep_receiving {
                    VlessRawUploadEnd::RequestTerminalFlushed { at }
                } else {
                    VlessRawUploadEnd::AnyTlsStreamClosed { at }
                };
                self.finished_upload = Some(observation);
                Ok(observation)
            }
            Err(failure) => {
                self.control.facts.fail(failure);
                let first = self.control.facts.inspect_io(|state| state.first_failure);
                Err(io_error(first.unwrap_or(failure)))
            }
        }
    }
}

impl NativeSocksWrite for AnyTlsStreamWriter {
    fn session_id(&self) -> Option<&str> {
        Some(&self.session_id)
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        self.control.session.psh_max_payload()
    }

    async fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        if self.closed || self.finished_upload.is_some() || self.control.is_closed() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if self.control.session.is_closed() || self.control.facts.cancellation.is_cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        self.control.facts.update(|state| {
            state.payload_write_uncertain_bytes = Some(input.len());
        });
        let result = self
            .control
            .session
            .write_stream(self.control.sid, input.to_vec(), &self.control.facts)
            .await;
        match result {
            Ok(()) => {
                self.control.facts.update(|state| {
                    state.payload_write_accepted_bytes += input.len() as u64;
                    state.payload_write_uncertain_bytes = None;
                    if state.first_payload_write_at.is_none() {
                        state.first_payload_write_at = Some(Instant::now());
                    }
                });
                Ok(input.len())
            }
            Err(failure) => {
                self.control.facts.fail(failure);
                Err(io_error(failure))
            }
        }
    }


    async fn close_session(&mut self) -> io::Result<()> {
        if self.closed {
            return Ok(());
        }
        let result = self.send_fin(false).await.map(|_| ());
        self.closed = true;
        // A completed half-close left the inbound slot with this owner.
        // The FIN claim prevents a second frame when retiring it early.
        self.control.session.drop_stream(self.control.sid);
        // Only the physical writer retires a failed transport. Replacing
        // its error with a caller-side cancellation loses the first cause.
        self.control.owner_retired();
        result
    }

    fn abort_session(&self) {
        self.control.facts.cancellation.cancel();
        self.control.session.abort_borrower(self.control.sid);
    }
}

impl NativeStreamingWrite for AnyTlsStreamWriter {
    type EndObservation = VlessRawUploadEnd;

    fn whole_connection_close(&self) -> bool {
        !self.half_close
    }

    fn response_end_stops_upload(&self) -> bool {
        true
    }

    async fn finish_upload(&mut self) -> io::Result<VlessRawUploadEnd> {
        if self.finished_upload.is_none() && !self.control.is_closed()
            && let Some(failure) = self.control.session.terminal_failure()
        {
            self.control.facts.fail(failure);
        }
        let end = self.send_fin(self.half_close).await?;
        if matches!(end, VlessRawUploadEnd::AnyTlsStreamClosed { .. })
            && let Some(failure) = self.control.facts.inspect_io(|state| state.first_failure)
        {
            return Err(io_error(failure));
        }
        Ok(end)
    }
}

impl Drop for AnyTlsStreamWriter {
    fn drop(&mut self) {
        if !self.closed {
            self.control.session.drop_stream(self.control.sid);
            self.control.owner_retired();
        }
    }
}

impl CaptureNativeWrite<AnyTlsStreamWriter> for AsyncRawSocksSessionReport {
    fn capture_write(
        &mut self,
        writer: &AnyTlsStreamWriter,
        admitted_at: Instant,
    ) -> Option<Instant> {
        self.capture_writer_facts(&writer.control.facts, admitted_at)
    }
}

impl StreamingRelayReport<AnyTlsStreamWriter> for AsyncRawSocksSessionReport {
    fn upload_eof(&mut self, at: Instant, admitted_at: Instant) {
        self.upload_eof = Some(at.saturating_duration_since(admitted_at));
    }

    fn upload_finished(&mut self, observation: VlessRawUploadEnd, _admitted_at: Instant) {
        self.upload_end = Some(observation);
    }

    fn streaming_closed() -> Self::End {
        Self::End::DirectionsClosed
    }
}
