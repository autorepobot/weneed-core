// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Ordinary raw TLS owns one connection and bounded, wake-driven socket IO.
//! The existing Reality/DoH adapter retains its original polling semantics.
use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Instant;

use rustls::ClientConnection;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use weneed_stream_transport::reality_async::RustlsAsyncStream;
use crate::vless_raw_state::{RawSessionFacts, VlessRawFailure, VlessRawPhase};

// Separate directional budgets ensure a backpressured TLS flush cannot use
// the read direction's work allowance. Exhaustion is a cooperative yield,
// while actual socket Pending retains the original readiness registration.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug)]
pub enum TestNativeShutdownOverride {
    Error(i32),
    Pending,
}

#[cfg(any(test, feature = "test-support"))]
std::thread_local! {
    // Each current-thread test owns its injection. A process-wide slot lets a
    // concurrent test change or inherit this stream's native shutdown behavior.
    static TEST_NATIVE_SHUTDOWN_OVERRIDE: std::cell::Cell<Option<TestNativeShutdownOverride>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(any(test, all(feature = "test-support", feature = "transport-ws")))]
fn test_native_shutdown_override() -> Option<TestNativeShutdownOverride> {
    TEST_NATIVE_SHUTDOWN_OVERRIDE.with(std::cell::Cell::get)
}

#[cfg(any(test, feature = "test-support"))]
pub struct TestNativeShutdownOverrideGuard(Option<TestNativeShutdownOverride>);

#[cfg(any(test, feature = "test-support"))]
impl Drop for TestNativeShutdownOverrideGuard {
    fn drop(&mut self) {
        TEST_NATIVE_SHUTDOWN_OVERRIDE.with(|slot| slot.set(self.0));
    }
}

#[cfg(any(test, feature = "test-support"))]
#[must_use]
pub fn override_native_shutdown_for_test(
    value: TestNativeShutdownOverride,
) -> TestNativeShutdownOverrideGuard {
    let previous = TEST_NATIVE_SHUTDOWN_OVERRIDE.with(|slot| slot.replace(Some(value)));
    TestNativeShutdownOverrideGuard(previous)
}
const POLL_DIRECTION_OPERATIONS: usize = 16;

#[derive(Clone, Copy)]
enum Direction {
    Read,
    Write,
}

#[derive(Default)]
struct IoSchedule {
    readers: AtomicUsize,
    writers: AtomicUsize,
    waiters: Mutex<(Option<Waker>, Option<Waker>)>,
}
impl IoSchedule {
    fn begin(&self, direction: Direction, waker: &Waker) {
        self.readers
            .store(POLL_DIRECTION_OPERATIONS, Ordering::Relaxed);
        self.writers
            .store(POLL_DIRECTION_OPERATIONS, Ordering::Relaxed);
        let mut waiters = self
            .waiters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let slot = match direction {
            Direction::Read => &mut waiters.0,
            Direction::Write => &mut waiters.1,
        };
        if !slot.as_ref().is_some_and(|old| old.will_wake(waker)) {
            *slot = Some(waker.clone());
        }
    }

    fn complete(&self, direction: Direction) {
        let mut waiters = self
            .waiters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match direction {
            Direction::Read => waiters.0 = None,
            Direction::Write => waiters.1 = None,
        }
    }

    fn admit(&self, direction: Direction, cx: &Context<'_>) -> bool {
        let budget = match direction {
            Direction::Read => &self.readers,
            Direction::Write => &self.writers,
        };
        if budget
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                left.checked_sub(1)
            })
            .is_ok()
        {
            true
        } else {
            cx.waker().wake_by_ref();
            false
        }
    }
}
impl Wake for IoSchedule {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let (read, write) = self
            .waiters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(read) = &read {
            read.wake_by_ref();
        }
        if let Some(write) = write
            && !read.as_ref().is_some_and(|read| read.will_wake(&write))
        {
            write.wake();
        }
    }
}

struct TransportDropRecorder(Arc<RawSessionFacts>);

impl Drop for TransportDropRecorder {
    fn drop(&mut self) {
        self.0
            .update(|facts| facts.transport_dropped_at = Some(Instant::now()));
    }
}

pub struct BoundedIo<IO> {
    // Field order guarantees `io` drops before `_drop_recorder` timestamps teardown.
    io: IO,
    _drop_recorder: TransportDropRecorder,
    schedule: Arc<IoSchedule>,
    write_closed: bool,
}
impl<IO> BoundedIo<IO> {
    pub fn inner_io(&self) -> Option<&IO> {
        Some(&self.io)
    }
}
impl<IO: AsyncRead + Unpin> AsyncRead for BoundedIo<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.schedule.admit(Direction::Read, cx) {
            return Poll::Pending;
        }
        Pin::new(&mut this.io).poll_read(cx, output)
    }
}
impl<IO: AsyncWrite + Unpin> AsyncWrite for BoundedIo<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if !this.schedule.admit(Direction::Write, cx) {
            return Poll::Pending;
        }
        Pin::new(&mut this.io).poll_write(cx, input)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if !this.schedule.admit(Direction::Write, cx) {
            return Poll::Pending;
        }
        Pin::new(&mut this.io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_closed {
            return Poll::Ready(Ok(()));
        }
        if !this.schedule.admit(Direction::Write, cx) {
            return Poll::Pending;
        }
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_closed {
            return Poll::Ready(Ok(()));
        }
        if !this.schedule.admit(Direction::Write, cx) {
            return Poll::Pending;
        }
        let result = Pin::new(&mut this.io).poll_shutdown(cx);
        if matches!(&result, Poll::Ready(Ok(()))) {
            this.write_closed = true;
        }
        result
    }
}

impl<IO: weneed_platform_net::RecordPlaintextBudget> weneed_platform_net::RecordPlaintextBudget
    for BoundedIo<IO>
{
    fn effective_max_plaintext(&self) -> Option<usize> {
        self.io.effective_max_plaintext()
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        self.io.preferred_write_chunk()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RawTlsEof {
    MissingCloseNotify,
    TruncatedRecord,
}
impl fmt::Display for RawTlsEof {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::MissingCloseNotify => "TLS transport EOF without close_notify",
            Self::TruncatedRecord => "TLS transport EOF inside a record",
        })
    }
}
impl std::error::Error for RawTlsEof {}

#[cfg(any(feature = "transport-ws", feature = "transport-mkcp"))]
#[derive(Clone, Copy, Eq, PartialEq)]
enum TlsShutdownStage {
    Combined,
    #[cfg(feature = "transport-ws")]
    WssNotifyFlushed,
    #[cfg(feature = "transport-mkcp")]
    FramedSession,
}

pub struct RawTlsAsyncStream<IO = TcpStream> {
    inner: RustlsAsyncStream<ClientConnection, BoundedIo<IO>>,
    schedule: Arc<IoSchedule>,
    facts: Arc<RawSessionFacts>,
    closing: bool,
    #[cfg(any(feature = "transport-ws", feature = "transport-mkcp"))]
    shutdown_stage: TlsShutdownStage,
    write_closed: bool,
    failed: bool,
    deferred_error: Option<io::Error>,
    tls_guard: Option<weneed_tls_certs::raw_tls_config::ClientTlsSessionGuard>,
    #[cfg(all(any(test, feature = "test-support"), feature = "transport-ws"))]
    test_native_shutdown: Option<TestNativeShutdownOverride>,
}
impl<IO: AsyncRead + AsyncWrite + Unpin> RawTlsAsyncStream<IO> {
    #[cfg(feature = "transport-xhttp")]
    pub(crate) fn enable_h2_peer_eof(&mut self) {
        self.inner.enable_h2_peer_eof();
    }

    pub fn new(io: IO, connection: ClientConnection, facts: Arc<RawSessionFacts>) -> Self {
        let schedule = Arc::new(IoSchedule::default());
        Self {
            inner: RustlsAsyncStream::new(
                BoundedIo {
                    io,
                    _drop_recorder: TransportDropRecorder(Arc::clone(&facts)),
                    schedule: Arc::clone(&schedule),
                    write_closed: false,
                },
                connection,
            ),
            schedule,
            facts,
            closing: false,
            #[cfg(any(feature = "transport-ws", feature = "transport-mkcp"))]
            shutdown_stage: TlsShutdownStage::Combined,
            write_closed: false,
            failed: false,
            deferred_error: None,
            tls_guard: None,
            #[cfg(all(any(test, feature = "test-support"), feature = "transport-ws"))]
            test_native_shutdown: test_native_shutdown_override(),
        }
    }

    #[must_use]
    pub fn with_client_config_ktls(
        mut self,
        cfg: &Arc<rustls::ClientConfig>,
    ) -> Self {
        crate::tls_bridge::ensure_protocol_ktls_probe_installed();
        self.inner = self.inner.with_client_config_ktls(cfg);
        self
    }

    /// Drives the client TLS handshake to completion on the bounded schedule.
    ///
    /// # Errors
    /// Returns any TLS protocol or underlying transport I/O error.
    pub async fn complete_handshake(&mut self) -> io::Result<()>
    where
        IO: 'static,
    {
        std::future::poll_fn(|cx| {
            self.schedule.begin(Direction::Write, cx.waker());
            let waker = Waker::from(Arc::clone(&self.schedule));
            let mut shared = Context::from_waker(&waker);
            let result = self.inner.poll_complete_client_handshake(&mut shared);
            if result.is_ready() {
                self.schedule.complete(Direction::Write);
            }
            result
        })
        .await
    }

    pub fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.inner.negotiated_alpn()
    }

    pub fn negotiated_protocol_version(&self) -> Option<rustls::ProtocolVersion> {
        self.inner.negotiated_protocol_version()
    }

    #[must_use]
    pub fn effective_max_plaintext(&self) -> Option<usize> {
        self.inner.effective_max_plaintext()
    }

    pub const fn inner_ref(&self) -> &RustlsAsyncStream<ClientConnection, BoundedIo<IO>> {
        &self.inner
    }

    pub fn peer_certificates(&self) -> Option<&[rustls::pki_types::CertificateDer<'static>]> {
        self.inner.peer_certificates()
    }

    /// Grants a raw bypass control for a completed plain TLS 1.3 client stream
    /// on pure-TCP carriers, or returns `Ok(None)` for TLS 1.2 or non-Vision kTLS.
    ///
    /// # Errors
    /// Returns `PermissionDenied` if the handshake is incomplete, local `close_notify`
    /// was already sent, the backend is transitioning, or Vision is enabled on kTLS.
    pub fn client_tls_direct_control_if_available(
        &mut self,
    ) -> io::Result<Option<weneed_stream_transport::reality_direct::RealityDirectControl>> {
        self.inner.client_tls_direct_control_if_available()
    }

    pub fn set_tls_session_guard(
        &mut self,
        guard: weneed_tls_certs::raw_tls_config::ClientTlsSessionGuard,
    ) {
        self.tls_guard = Some(guard);
    }

    #[must_use]
    pub const fn tls_session_guard(
        &self,
    ) -> Option<&weneed_tls_certs::raw_tls_config::ClientTlsSessionGuard> {
        self.tls_guard.as_ref()
    }

    #[cfg(any(feature = "transport-ws", test))]
    pub fn closure_snapshot(&self) -> weneed_stream_transport::reality_async::TlsClosureSnapshot {
        self.inner.closure_snapshot()
    }

    /// Explicit ordinary-WSS protocol phase; the original shutdown still owns
    /// the real TCP result and is driven separately by the same WS owner.
    #[cfg(feature = "transport-ws")]
    pub fn poll_wss_close_notify(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(error) = self.prior_error() {
            return Poll::Ready(Err(error));
        }
        self.closing = true;
        self.schedule.begin(Direction::Write, cx.waker());
        let waker = Waker::from(Arc::clone(&self.schedule));
        let result = self
            .inner
            .poll_flush_close_notify(&mut Context::from_waker(&waker));
        if matches!(&result, Poll::Ready(Ok(()))) {
            self.shutdown_stage = TlsShutdownStage::WssNotifyFlushed;
        }
        if matches!(&result, Poll::Ready(Err(_))) {
            self.failed = true;
        }
        if result.is_ready() {
            self.schedule.complete(Direction::Write);
        }
        result
    }

    #[cfg(feature = "transport-mkcp")]
    pub(crate) fn close_after_both_terminals(&mut self) {
        self.shutdown_stage = TlsShutdownStage::FramedSession;
    }

    fn poll_transport_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        #[cfg(feature = "transport-mkcp")]
        if self.shutdown_stage == TlsShutdownStage::FramedSession {
            let result = crate::mkcp::framed_tls::poll_retire(&mut self.inner, cx);
            if let Some(at) = self.inner.closure_snapshot().peer_close_notify_at {
                self.facts.update(|state| state.tls_peer_close_notify_at = Some(at));
            }
            return result;
        }
        #[cfg(all(any(test, feature = "test-support"), feature = "transport-ws"))]
        if self.shutdown_stage == TlsShutdownStage::WssNotifyFlushed
            && let Some(behavior) = self.test_native_shutdown
        {
            return match behavior {
                TestNativeShutdownOverride::Error(code) => {
                    Poll::Ready(Err(io::Error::from_raw_os_error(code)))
                }
                TestNativeShutdownOverride::Pending => Poll::Pending,
            };
        }
        #[cfg(feature = "transport-ws")]
        if self.shutdown_stage == TlsShutdownStage::WssNotifyFlushed {
            return self.inner.poll_wss_carrier_shutdown(cx);
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn prior_error(&mut self) -> Option<io::Error> {
        if let Some(error) = self.deferred_error.take() {
            self.failed = true;
            Some(error)
        } else if self.failed {
            Some(io::ErrorKind::BrokenPipe.into())
        } else {
            None
        }
    }

    fn eof_error(&self, error: io::Error) -> io::Error {
        use weneed_stream_transport::reality_async::{TlsFailureOperation, TlsFailureSource};

        if error.kind() != io::ErrorKind::UnexpectedEof {
            return error;
        }
        let Some(failure) = self.inner.closure_snapshot().first_failure else {
            return error;
        };
        if failure.operation != TlsFailureOperation::ReadPlaintext || failure.kind != error.kind() {
            return error;
        }
        let evidence = match failure.source {
            TlsFailureSource::MissingCloseNotify => RawTlsEof::MissingCloseNotify,
            TlsFailureSource::TruncatedRecord => RawTlsEof::TruncatedRecord,
            TlsFailureSource::Io | TlsFailureSource::Tls => return error,
        };
        io::Error::new(error.kind(), evidence)
    }

    // A blocked write must not block receiving plaintext. The combined waker
    // preserves both directional waiters if this flush replaces socket write
    // readiness. No new control record is flushed after upload shutdown starts
    // or once direct-write outer TLS bypass has been requested.
    fn poll_read_control(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if !self.closing
            && !self.inner.direct_write_requested()
            && let Poll::Ready(Err(error)) = Pin::new(&mut self.inner).poll_flush(cx)
        {
            return Err(error);
        }
        Ok(())
    }
}
impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for RawTlsAsyncStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(error) = this.prior_error() {
            return Poll::Ready(Err(error));
        }
        this.schedule.begin(Direction::Read, cx.waker());
        let waker = Waker::from(Arc::clone(&this.schedule));
        let mut shared = Context::from_waker(&waker);
        let before = output.filled().len();
        let result = if let Err(error) = this.poll_read_control(&mut shared) {
            Poll::Ready(Err(error))
        } else {
            let read = Pin::new(&mut this.inner).poll_read(&mut shared, output);
            match read {
                Poll::Ready(Err(error)) => Poll::Ready(Err(this.eof_error(error))),
                other => match this.poll_read_control(&mut shared) {
                    Err(error) if output.filled().len() != before => {
                        // Deliver already decrypted data exactly once before
                        // surfacing a concurrent control-write failure.
                        let phase = if this.facts.snapshot().response_validated_at.is_some() {
                            VlessRawPhase::Read
                        } else {
                            VlessRawPhase::ResponseHeader
                        };
                        this.facts.fail(VlessRawFailure::tls(phase, &error));
                        this.deferred_error = Some(error);
                        other
                    }
                    Err(error) => Poll::Ready(Err(error)),
                    Ok(()) => other,
                },
            }
        };
        if matches!(&result, Poll::Ready(Ok(())))
            && output.filled().len() == before
            && let Some(at) = this.inner.closure_snapshot().peer_close_notify_at
        {
            // HTTP/2 END_STREAM is independent of the TLS record layer.
            this.facts.update(|state| {
                state.tls_peer_close_notify_at.get_or_insert(at);
            });
        }
        if matches!(&result, Poll::Ready(Err(_))) {
            this.failed = true;
        }
        if result.is_ready() {
            this.schedule.complete(Direction::Read);
        }
        result
    }
}
impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for RawTlsAsyncStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(error) = this.prior_error() {
            return Poll::Ready(Err(error));
        }
        if this.closing {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        this.schedule.begin(Direction::Write, cx.waker());
        let waker = Waker::from(Arc::clone(&this.schedule));
        let result = Pin::new(&mut this.inner).poll_write(&mut Context::from_waker(&waker), input);
        if matches!(&result, Poll::Ready(Err(_))) {
            this.failed = true;
        }
        if result.is_ready() {
            this.schedule.complete(Direction::Write);
        }
        result
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if bufs.iter().all(|slice| slice.is_empty()) {
            return Poll::Ready(Ok(0));
        }
        if let Some(error) = this.prior_error() {
            return Poll::Ready(Err(error));
        }
        if this.closing {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        this.schedule.begin(Direction::Write, cx.waker());
        let waker = Waker::from(Arc::clone(&this.schedule));
        let result =
            Pin::new(&mut this.inner).poll_write_vectored(&mut Context::from_waker(&waker), bufs);
        if matches!(&result, Poll::Ready(Err(_))) {
            this.failed = true;
        }
        if result.is_ready() {
            this.schedule.complete(Direction::Write);
        }
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(error) = this.prior_error() {
            return Poll::Ready(Err(error));
        }
        if this.write_closed {
            return Poll::Ready(Ok(()));
        }
        this.schedule.begin(Direction::Write, cx.waker());
        let waker = Waker::from(Arc::clone(&this.schedule));
        let result = Pin::new(&mut this.inner).poll_flush(&mut Context::from_waker(&waker));
        if matches!(&result, Poll::Ready(Err(_))) {
            this.failed = true;
        }
        if result.is_ready() {
            this.schedule.complete(Direction::Write);
        }
        result
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(error) = this.prior_error() {
            return Poll::Ready(Err(error));
        }
        if this.write_closed {
            return Poll::Ready(Ok(()));
        }
        this.closing = true;
        this.schedule.begin(Direction::Write, cx.waker());
        let waker = Waker::from(Arc::clone(&this.schedule));
        let result = this.poll_transport_shutdown(&mut Context::from_waker(&waker));
        match &result {
            Poll::Ready(Ok(())) => this.write_closed = true,
            Poll::Ready(Err(_)) => this.failed = true,
            Poll::Pending => {}
        }
        if result.is_ready() {
            this.schedule.complete(Direction::Write);
        }
        result
    }
}

impl<IO> weneed_platform_net::RecordPlaintextBudget for RawTlsAsyncStream<IO> {
    fn effective_max_plaintext(&self) -> Option<usize> {
        self.inner.effective_max_plaintext()
    }

    fn preferred_write_chunk(&self) -> Option<usize> {
        self.inner.effective_max_plaintext().filter(|&p| p < 16 * 1024)
    }
}

#[cfg(test)]
#[path = "unit_tests/raw_tls_async_tests.rs"]
mod tests;
