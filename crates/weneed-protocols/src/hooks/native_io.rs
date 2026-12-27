// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Type erasure for external outbounds. The relay sees the same signals
//! and submission receipts on either side of the dynamic boundary.

use crate::native_socks_transport::{
    CaptureNativeWrite, NativeFuture, NativeSocksRead, NativeSocksWrite, NativeStreamingWrite,
    StreamEndPolicy, StreamEndWatch,
};
use crate::socks_raw_async_session::AsyncRawSocksSessionReport;
use crate::native_socks_transport::StreamUploadEnd;
use std::io;
use std::time::{Duration, Instant};
#[cfg(feature = "transport-mkcp")]
use weneed_reality_server_flight::CancellationToken;

pub trait DynNativeRead: Send + 'static {
    fn read_boxed<'a>(&'a mut self, output: &'a mut [u8]) -> NativeFuture<'a, io::Result<usize>>;
}

pub trait DynNativeWrite: Send + 'static {
    fn session_id(&self) -> Option<&str>;
    fn preferred_write_chunk(&self) -> Option<usize> {
        None
    }
    fn first_payload_wait(&self) -> Option<Duration> {
        None
    }
    #[cfg(feature = "transport-mkcp")]
    fn peer_upload_stop(&self) -> Option<CancellationToken> {
        None
    }
    fn end_policy(&self) -> StreamEndPolicy {
        StreamEndPolicy::Duplex
    }
    fn end_watch(&self) -> StreamEndWatch {
        StreamEndWatch::None
    }
    fn write_boxed<'a>(&'a mut self, input: &'a [u8]) -> NativeFuture<'a, io::Result<usize>>;
    fn close_session_boxed(&mut self) -> NativeFuture<'_, io::Result<()>>;
    fn skip_graceful_close(&self) {}
    fn abort_session(&self);
    fn finish_upload_boxed(&mut self) -> NativeFuture<'_, io::Result<StreamUploadEnd>>;
    fn capture_write(
        &self,
        _report: &mut AsyncRawSocksSessionReport,
        _admitted_at: Instant,
    ) -> Option<Instant> {
        None
    }
}

pub struct BoxedNativeRead(pub Box<dyn DynNativeRead>);
pub struct BoxedNativeWrite(pub Box<dyn DynNativeWrite>);

impl NativeSocksRead for BoxedNativeRead {
    async fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.0.read_boxed(output).await
    }
}

impl NativeSocksWrite for BoxedNativeWrite {
    fn session_id(&self) -> Option<&str> {
        self.0.session_id()
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        self.0.preferred_write_chunk()
    }

    fn first_payload_wait(&self) -> Option<Duration> {
        self.0.first_payload_wait()
    }

    #[cfg(feature = "transport-mkcp")]
    fn peer_upload_stop(&self) -> Option<CancellationToken> {
        self.0.peer_upload_stop()
    }

    async fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.0.write_boxed(input).await
    }

    async fn close_session(&mut self) -> io::Result<()> {
        self.0.close_session_boxed().await
    }

    fn skip_graceful_close(&self) {
        self.0.skip_graceful_close();
    }

    fn abort_session(&self) {
        self.0.abort_session();
    }
}

impl NativeStreamingWrite for BoxedNativeWrite {
    type EndObservation = StreamUploadEnd;

    fn end_policy(&self) -> StreamEndPolicy {
        self.0.end_policy()
    }

    fn end_watch(&self) -> StreamEndWatch {
        self.0.end_watch()
    }

    async fn finish_upload(&mut self) -> io::Result<Self::EndObservation> {
        self.0.finish_upload_boxed().await
    }
}

impl CaptureNativeWrite<BoxedNativeWrite> for AsyncRawSocksSessionReport {
    fn capture_write(
        &mut self,
        writer: &BoxedNativeWrite,
        admitted_at: Instant,
    ) -> Option<Instant> {
        writer.0.capture_write(self, admitted_at)
    }
}

struct NativeReader<R>(R);
struct NativeWriter<W>(W);

/// Erase only at the external outbound boundary. Stream-local end rules
/// stay with the concrete writer and never depend on a downcast.
pub fn box_native_stream<R, W>(reader: R, writer: W) -> (BoxedNativeRead, BoxedNativeWrite)
where
    R: NativeSocksRead + 'static,
    W: NativeStreamingWrite<EndObservation = StreamUploadEnd> + 'static,
    AsyncRawSocksSessionReport: CaptureNativeWrite<W>,
{
    (
        BoxedNativeRead(Box::new(NativeReader(reader))),
        BoxedNativeWrite(Box::new(NativeWriter(writer))),
    )
}

impl<R: NativeSocksRead + 'static> DynNativeRead for NativeReader<R> {
    fn read_boxed<'a>(&'a mut self, output: &'a mut [u8]) -> NativeFuture<'a, io::Result<usize>> {
        Box::pin(self.0.read(output))
    }
}

impl<W> DynNativeWrite for NativeWriter<W>
where
    W: NativeStreamingWrite<EndObservation = StreamUploadEnd> + 'static,
    AsyncRawSocksSessionReport: CaptureNativeWrite<W>,
{
    fn session_id(&self) -> Option<&str> {
        self.0.session_id()
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        self.0.preferred_write_chunk()
    }

    fn first_payload_wait(&self) -> Option<Duration> {
        self.0.first_payload_wait()
    }

    #[cfg(feature = "transport-mkcp")]
    fn peer_upload_stop(&self) -> Option<CancellationToken> {
        self.0.peer_upload_stop()
    }

    fn end_policy(&self) -> StreamEndPolicy {
        self.0.end_policy()
    }

    fn end_watch(&self) -> StreamEndWatch {
        self.0.end_watch()
    }

    fn write_boxed<'a>(&'a mut self, input: &'a [u8]) -> NativeFuture<'a, io::Result<usize>> {
        Box::pin(self.0.write(input))
    }

    fn close_session_boxed(&mut self) -> NativeFuture<'_, io::Result<()>> {
        Box::pin(self.0.close_session())
    }

    fn skip_graceful_close(&self) {
        self.0.skip_graceful_close();
    }

    fn abort_session(&self) {
        self.0.abort_session();
    }

    fn finish_upload_boxed(&mut self) -> NativeFuture<'_, io::Result<StreamUploadEnd>> {
        Box::pin(self.0.finish_upload())
    }

    fn capture_write(
        &self,
        report: &mut AsyncRawSocksSessionReport,
        admitted_at: Instant,
    ) -> Option<Instant> {
        report.capture_write(&self.0, admitted_at)
    }
}

#[cfg(test)]
mod tests;
