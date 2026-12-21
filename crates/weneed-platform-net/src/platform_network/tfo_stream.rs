// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Deferred TCP Fast Open (`SYN`-with-data) async stream state machine.
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]` at crate root); all OS FFI lives inside
//! `weneed-network-source`.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{SocketAddr, TcpStream as StdTcpStream};
#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
use std::os::fd::AsRawFd as _;
#[cfg(windows)]
use std::os::windows::io::AsSocket as _;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker, ready};
use std::time::{Duration, Instant};

use bytes::Bytes;
use socket2::{SockAddr, Socket};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream as TokioTcpStream;
use tokio::sync::watch;
use weneed_reality_server_flight::CancellationToken;

use super::connect_attempt::{is_connect_pending, observe_connect_io_error};
use super::{FailureOrigin, PlatformNetwork, PlatformNetworkError};

mod admission;
mod progress;
mod receipt;
pub(super) use admission::DeferredPath;
use progress::{Interest, Progress, Unsent};
use receipt::OpenFailure;
pub use receipt::TcpOpenReceipt;

/// Default read grace window before an empty-payload connect is triggered on read-first flows,
/// letting client-speaks-first protocols (`copy_bidirectional`, TLS, HTTP) win with `SYN`-with-data
/// while preventing server-speaks-first protocols (SSH/SMTP/banner) from deadlocking.
pub const DEFAULT_TFO_READ_GRACE: Duration = Duration::from_millis(50);

const MAX_TFO_INITIAL_PAYLOAD: usize = 64 * 1024;

#[derive(Clone)]
pub(super) struct DeferredTfoCancellation {
    tokens: Option<crate::hooks::PlatformCancellationSet>,
    wake: Option<watch::Receiver<bool>>,
    external: CancellationToken,
}

impl DeferredTfoCancellation {
    pub(super) fn from_query(
        token: &CancellationToken,
        wake: watch::Receiver<bool>,
    ) -> Self {
        Self {
            tokens: Some(crate::hooks::PlatformCancellationSet::single(token.clone())),
            wake: Some(wake),
            external: CancellationToken::new(),
        }
    }

    pub(super) fn from_platform_cancellation<C: crate::hooks::PlatformCancellation>(
        cancellation: &C,
    ) -> Self {
        Self {
            tokens: Some(cancellation.snapshot_cancellation_set()),
            wake: None,
            external: CancellationToken::new(),
        }
    }

    pub(super) fn cancel_external(&self) {
        self.external.cancel();
    }

    pub(super) fn is_cancelled(&self) -> bool {
        self.external.is_cancelled()
            || self
                .tokens
                .as_ref()
                .is_some_and(crate::hooks::PlatformCancellation::is_cancelled)
            || self.wake.as_ref().is_some_and(|rx| *rx.borrow())
    }

    pub(super) async fn cancelled(&self) {
        let mut wake = self.wake.clone();
        tokio::select! {
            biased;
            () = self.external.cancelled() => {}
            () = async {
                if let Some(tokens) = &self.tokens {
                    crate::hooks::PlatformCancellation::cancelled(tokens).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
            () = async {
                if let Some(rx) = &mut wake {
                    while !*rx.borrow_and_update() {
                        if rx.changed().await.is_err() {
                            std::future::pending::<()>().await;
                        }
                    }
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
}

pub(super) struct DeferredEgressMeta {
    pub(super) enabled: bool,
    pub(super) bind_interface: Option<Box<str>>,
    pub(super) netns_name: Option<Box<str>>,
    #[cfg(target_os = "linux")]
    pub(super) netns_handle: Option<Arc<crate::netns_runtime::LinuxNetnsHandle>>,
}

impl DeferredEgressMeta {
    fn record_for_stream(self, stream: &TokioTcpStream) {
        if self.enabled
            && let (Ok(local), Ok(peer)) = (stream.local_addr(), stream.peer_addr())
        {
            crate::anti_dpi::tcp_fragment::record_connected_tcp_egress(
                local,
                peer,
                crate::anti_dpi::tcp_fragment::ConnectedTcpEgressRecord {
                    bind_interface: self.bind_interface,
                    netns_name: self.netns_name,
                    #[cfg(target_os = "linux")]
                    netns_handle: self.netns_handle,
                },
            );
        }
    }
}

pub(super) struct PendingTfoSocket {
    pub(super) platform: PlatformNetwork,
    pub(super) socket: Socket,
    pub(super) target: SocketAddr,
    pub(super) local_addr: Option<SocketAddr>,
    pub(super) deadline: Instant,
    pub(super) tcp_no_delay: bool,
    pub(super) path: DeferredPath,
    pub(super) egress_meta: DeferredEgressMeta,
    pub(super) cancellation: DeferredTfoCancellation,
}

impl PendingTfoSocket {
    fn check_lifetime(&self) -> Result<(), PlatformNetworkError> {
        self.path.check_lifetime(&self.cancellation, self.deadline)
    }
}

struct ConnectOutcome {
    stream: TokioTcpStream,
    bytes_sent: usize,
    used_tfo_syn_data: bool,
    path: DeferredPath,
    egress_meta: DeferredEgressMeta,
}

type DeferredConnectFuture =
    Pin<Box<dyn Future<Output = Result<ConnectOutcome, (PlatformNetworkError, io::Error)>> + Send>>;

struct ConnectingTfoSocket {
    initial: Bytes,
    progress: Arc<Progress>,
    fut: DeferredConnectFuture,
    cancel_flag: Arc<AtomicBool>,
    cancellation: DeferredTfoCancellation,
    local_addr: Option<SocketAddr>,
    target: SocketAddr,
    platform: PlatformNetwork,
}

enum DeferredTfoState {
    Pending(Box<PendingTfoSocket>),
    Connecting(Box<ConnectingTfoSocket>),
    Connected {
        stream: TokioTcpStream,
        used_tfo_syn_data: bool,
        unsent: Option<Box<Unsent>>,
    },
    Failed {
        local_addr: Option<SocketAddr>,
        target: SocketAddr,
        cause: Option<OpenFailure>,
    },
}

/// Async TCP stream that defers the OS TCP Fast Open connect syscall (`ConnectEx` on Windows,
/// `connectx` on macOS/iOS, implicit-connect `sendto` on FreeBSD) until the first application
/// write or until the read-grace timer elapses for server-speaks-first protocols.
///
/// A successful first write transfers ownership of a bounded prefix. Flush
/// before relying on the connection or observing TFO usage. A subsequent
/// read, write or shutdown also drives the connect and any unsent bytes.
pub struct DeferredTfoTcpStream {
    state: DeferredTfoState,
    receipt: Option<TcpOpenReceipt>,
    read_grace: Duration,
    read_grace_fut: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
    read_waker: Option<Waker>,
}

impl fmt::Debug for DeferredTfoTcpStream {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = formatter.debug_struct("DeferredTfoTcpStream");
        match &self.state {
            DeferredTfoState::Pending(pending) => {
                s.field("state", &"Pending")
                    .field("local_addr", &pending.local_addr)
                    .field("target", &pending.target);
            }
            DeferredTfoState::Connecting(conn) => {
                s.field("state", &"Connecting")
                    .field("write_initiated", &!conn.initial.is_empty())
                    .field("local_addr", &conn.local_addr)
                    .field("target", &conn.target);
            }
            DeferredTfoState::Connected {
                used_tfo_syn_data, ..
            } => {
                s.field("state", &"Connected")
                    .field("used_tfo_syn_data", used_tfo_syn_data);
            }
            DeferredTfoState::Failed {
                local_addr, target, ..
            } => {
                s.field("state", &"Failed")
                    .field("local_addr", local_addr)
                    .field("target", target);
            }
        }
        s.finish_non_exhaustive()
    }
}

impl Drop for DeferredTfoTcpStream {
    fn drop(&mut self) {
        match &self.state {
            DeferredTfoState::Pending(pending) => {
                pending.cancellation.cancel_external();
            }
            DeferredTfoState::Connecting(conn) => {
                conn.cancel_flag.store(true, Ordering::Release);
                conn.cancellation.cancel_external();
            }
            DeferredTfoState::Connected { .. } | DeferredTfoState::Failed { .. } => {}
        }
    }
}

impl DeferredTfoTcpStream {
    pub(super) fn new_pending(pending: PendingTfoSocket) -> Self {
        Self {
            state: DeferredTfoState::Pending(Box::new(pending)),
            receipt: None,
            read_grace: DEFAULT_TFO_READ_GRACE,
            read_grace_fut: None,
            read_waker: None,
        }
    }

    /// Observe the connect and any unsent first-write bytes before a
    /// protocol library takes ownership of this deferred socket.
    #[must_use]
    pub fn opening_receipt(&mut self) -> Option<TcpOpenReceipt> {
        if self.as_tcp_stream().is_some() {
            return None;
        }
        let receipt = self.receipt.get_or_insert_with(TcpOpenReceipt::new);
        if let DeferredTfoState::Failed { cause, .. } = &self.state {
            receipt.complete(Err(cause.clone().unwrap_or_else(OpenFailure::closed)));
        }
        Some(receipt.clone())
    }

    /// Overrides the read grace timeout before issuing a zero-byte connect on read-first flows.
    #[cfg(any(test, feature = "test-support"))]
    pub fn set_read_grace(&mut self, grace: Duration) {
        self.read_grace = grace;
        self.read_grace_fut = None;
    }

    /// Signals cancellation for a pending or in-flight deferred TFO connect attempt.
    pub fn cancel(&self) {
        match &self.state {
            DeferredTfoState::Pending(pending) => pending.cancellation.cancel_external(),
            DeferredTfoState::Connecting(conn) => {
                conn.cancel_flag.store(true, Ordering::Release);
                conn.cancellation.cancel_external();
            }
            DeferredTfoState::Connected {
                unsent: Some(prefix),
                ..
            } => prefix.cancel(),
            DeferredTfoState::Connected { .. } | DeferredTfoState::Failed { .. } => {}
        }
    }

    /// Returns the local socket address (the pre-bound address before connect, or the connected
    /// socket's `local_addr()` once established).
    ///
    /// # Errors
    /// Returns `NotConnected` if no bound address is available, or propagates `TcpStream::local_addr`.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match &self.state {
            DeferredTfoState::Connected { stream, .. } => stream.local_addr(),
            DeferredTfoState::Pending(pending) => pending
                .socket
                .local_addr()
                .ok()
                .and_then(|sa| sa.as_socket())
                .or(pending.local_addr)
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected)),
            DeferredTfoState::Connecting(conn) => conn
                .local_addr
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected)),
            DeferredTfoState::Failed { local_addr, .. } => {
                local_addr.ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))
            }
        }
    }

    /// Returns the remote target socket address (configured target before connect, or the
    /// connected socket's `peer_addr()` once established).
    ///
    /// # Errors
    /// Propagates `TcpStream::peer_addr` once connected.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        match &self.state {
            DeferredTfoState::Connected { stream, .. } => stream.peer_addr(),
            DeferredTfoState::Pending(pending) => Ok(pending.target),
            DeferredTfoState::Connecting(conn) => Ok(conn.target),
            DeferredTfoState::Failed { target, .. } => Ok(*target),
        }
    }

    /// Borrows the connected socket once the initial prefix has drained.
    #[must_use]
    pub const fn as_tcp_stream(&self) -> Option<&TokioTcpStream> {
        match &self.state {
            DeferredTfoState::Connected {
                stream,
                unsent: None,
                ..
            } => Some(stream),
            _ => None,
        }
    }

    /// Returns `true` when the connection completed with initial payload transmitted via OS TFO.
    #[must_use]
    pub const fn used_tfo_syn_data(&self) -> bool {
        match &self.state {
            DeferredTfoState::Connected {
                used_tfo_syn_data, ..
            } => *used_tfo_syn_data,
            DeferredTfoState::Pending(_)
            | DeferredTfoState::Connecting(_)
            | DeferredTfoState::Failed { .. } => false,
        }
    }

    /// Returns `true` once the deferred connect has completed and transitioned to `Connected`.
    #[must_use]
    pub const fn is_connected(&self) -> bool {
        matches!(self.state, DeferredTfoState::Connected { .. })
    }

    fn wake_read(&mut self) {
        if let Some(waker) = self.read_waker.take() {
            waker.wake();
        }
    }

    fn start_connect_from_pending(&mut self, initial: Bytes) -> io::Result<()> {
        self.read_grace_fut = None;
        // A write can supersede a reader's grace timer. That reader must
        // re-poll the connect even if the writer never performs another IO.
        self.wake_read();
        let prev = std::mem::replace(
            &mut self.state,
            DeferredTfoState::Failed {
                local_addr: None,
                target: SocketAddr::from(([0, 0, 0, 0], 0)),
                cause: None,
            },
        );
        let DeferredTfoState::Pending(pending) = prev else {
            return Err(io::ErrorKind::BrokenPipe.into());
        };
        let local_addr = pending
            .socket
            .local_addr()
            .ok()
            .and_then(|sa| sa.as_socket())
            .or(pending.local_addr);
        let target = pending.target;
        let platform = pending.platform.clone();
        if let Err(error) = pending.check_lifetime() {
            let reason = platform
                .inner
                .counters
                .fail(FailureOrigin::FinishTokio, error);
            return Err(self.fail(local_addr, target, platform_error_to_io_error(reason)));
        }

        let cancel_flag = Arc::new(AtomicBool::new(false));
        let cancellation = pending.cancellation.clone();
        let fut = Box::pin(execute_tfo_connect(
            *pending,
            initial.clone(),
            Arc::clone(&cancel_flag),
        ));
        self.state = DeferredTfoState::Connecting(Box::new(ConnectingTfoSocket {
            initial,
            progress: Arc::default(),
            fut,
            cancel_flag,
            cancellation,
            local_addr,
            target,
            platform,
        }));
        Ok(())
    }

    fn fail(
        &mut self,
        local_addr: Option<SocketAddr>,
        target: SocketAddr,
        error: io::Error,
    ) -> io::Error {
        // An irreversible failure must not make write_all retry the same
        // interrupted operation indefinitely.
        let error = if error.kind() == io::ErrorKind::Interrupted {
            io::Error::new(io::ErrorKind::ConnectionAborted, error)
        } else {
            error
        };
        let cause = OpenFailure::new(error);
        if let Some(receipt) = self.receipt.take() {
            receipt.complete(Err(cause.clone()));
        }
        let error = cause.to_io_error();
        self.state = DeferredTfoState::Failed {
            local_addr,
            target,
            cause: Some(cause),
        };
        error
    }

    fn poll_connecting(&mut self, cx: &Context<'_>, interest: Interest) -> Poll<io::Result<()>> {
        let DeferredTfoState::Connecting(conn) = &mut self.state else {
            return Poll::Ready(Ok(()));
        };
        let local_addr = conn.local_addr;
        let target = conn.target;
        let result = ready!(
            conn.progress
                .poll(interest, cx, |cx| conn.fut.as_mut().poll(cx))
        );
        match result.and_then(|outcome| conn.finish(outcome)) {
            Ok(state) => {
                self.state = state;
                if self.as_tcp_stream().is_some() && let Some(receipt) = self.receipt.take() {
                    receipt.complete(Ok(()));
                }
                Poll::Ready(Ok(()))
            }
            Err((reason, error)) => {
                conn.platform
                    .inner
                    .counters
                    .fail(FailureOrigin::FinishTokio, reason);
                Poll::Ready(Err(self.fail(local_addr, target, error)))
            }
        }
    }

    fn poll_ready(&mut self, cx: &Context<'_>, interest: Interest) -> Poll<io::Result<()>> {
        ready!(self.poll_connecting(cx, interest))?;
        match &mut self.state {
            DeferredTfoState::Connected { stream, unsent, .. } => {
                if let Some(prefix) = unsent {
                    if let Err(error) = ready!(prefix.poll_drain(stream, interest, cx)) {
                        let local = stream.local_addr().ok();
                        let target = prefix.target();
                        return Poll::Ready(Err(self.fail(local, target, error)));
                    }
                    *unsent = None;
                    if let Some(receipt) = self.receipt.take() {
                        receipt.complete(Ok(()));
                    }
                }
                Poll::Ready(Ok(()))
            }
            DeferredTfoState::Failed { cause, .. } => Poll::Ready(Err(cause.as_ref().map_or_else(
                || io::ErrorKind::BrokenPipe.into(),
                OpenFailure::to_io_error,
            ))),
            _ => Poll::Ready(Err(io::ErrorKind::NotConnected.into())),
        }
    }
}

impl ConnectingTfoSocket {
    fn finish(
        &self,
        outcome: ConnectOutcome,
    ) -> Result<DeferredTfoState, (PlatformNetworkError, io::Error)> {
        if self.cancellation.is_cancelled() {
            let reason = PlatformNetworkError::Cancelled;
            return Err((reason, platform_error_to_io_error(reason)));
        }
        outcome.path.check().map_err(|reason| (reason, platform_error_to_io_error(reason)))?;
        let unsent = Unsent::after_connect(
            &self.initial,
            outcome.bytes_sent,
            self.target,
            &self.cancellation,
            outcome.path,
        )
        .map_err(|error| {
            (
                PlatformNetworkError::Finalize {
                    kind: super::PlatformIoErrorKind::from_io_error(&error),
                },
                error,
            )
        })?;
        outcome.egress_meta.record_for_stream(&outcome.stream);
        self.platform
            .inner
            .counters
            .connects_completed
            .fetch_add(1, Ordering::AcqRel);
        Ok(DeferredTfoState::Connected {
            stream: outcome.stream,
            used_tfo_syn_data: outcome.used_tfo_syn_data,
            unsent,
        })
    }
}

impl AsyncRead for DeferredTfoTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        if let DeferredTfoState::Pending(pending) = &mut this.state {
            if let Err(error) = pending.check_lifetime() {
                let local_addr = pending.local_addr;
                let target = pending.target;
                let reason = pending
                    .platform
                    .inner
                    .counters
                    .fail(FailureOrigin::FinishTokio, error);
                this.read_grace_fut = None;
                return Poll::Ready(Err(this.fail(
                    local_addr,
                    target,
                    platform_error_to_io_error(reason),
                )));
            }

            if !this.read_grace.is_zero() {
                if this.read_grace_fut.is_none() {
                    let grace = this.read_grace;
                    let deadline = pending.deadline;
                    let cancellation = pending.cancellation.clone();
                    let path_lease = pending.path.lease().cloned();
                    let sleep_dur = deadline
                        .saturating_duration_since(Instant::now())
                        .min(grace);
                    this.read_grace_fut = Some(Box::pin(async move {
                        tokio::select! {
                            biased;
                            () = cancellation.cancelled() => {}
                            () = wait_for_lease_cancel(path_lease.as_ref()) => {}
                            () = tokio::time::sleep(sleep_dur) => {}
                        }
                    }));
                }
                if let Some(grace_fut) = this.read_grace_fut.as_mut()
                    && grace_fut.as_mut().poll(cx).is_pending()
                {
                    this.read_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                this.read_grace_fut = None;
            }
            this.start_connect_from_pending(Bytes::new())?;
        }
        match this.poll_ready(cx, Interest::Read) {
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending if !this.is_connected() => return Poll::Pending,
            _ => {}
        }
        // A peer may need us to consume a banner before it can read the
        // entire suffix. Keep the socket readable while the send is blocked.
        let DeferredTfoState::Connected { stream, .. } = &mut this.state else {
            return Poll::Ready(Err(io::ErrorKind::NotConnected.into()));
        };
        Pin::new(stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for DeferredTfoTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        if matches!(this.state, DeferredTfoState::Pending(_)) {
            let len = buf.len().min(MAX_TFO_INITIAL_PAYLOAD);
            this.start_connect_from_pending(Bytes::copy_from_slice(&buf[..len]))?;
            // The stream owns the complete prefix, including any bytes not
            // sent by the OS. No later slice can receive its byte count.
            if let Poll::Ready(Err(error)) = this.poll_connecting(cx, Interest::Submit) {
                return Poll::Ready(Err(error));
            }
            return Poll::Ready(Ok(len));
        }
        ready!(this.poll_ready(cx, Interest::Write))?;
        let DeferredTfoState::Connected { stream, .. } = &mut this.state else {
            return Poll::Ready(Err(io::ErrorKind::NotConnected.into()));
        };
        Pin::new(stream).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let Some(first) = bufs.iter().find(|slice| !slice.is_empty()) else {
            return Poll::Ready(Ok(0));
        };
        if matches!(self.state, DeferredTfoState::Pending(_)) {
            return self.poll_write(cx, first);
        }
        ready!(self.poll_ready(cx, Interest::Write))?;
        let DeferredTfoState::Connected { stream, .. } = &mut self.state else {
            return Poll::Ready(Err(io::ErrorKind::NotConnected.into()));
        };
        Pin::new(stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.as_tcp_stream()
            .is_some_and(AsyncWrite::is_write_vectored)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if matches!(self.state, DeferredTfoState::Pending(_)) {
            return Poll::Ready(Ok(()));
        }
        ready!(self.poll_ready(cx, Interest::Flush))?;
        let DeferredTfoState::Connected { stream, .. } = &mut self.state else {
            return Poll::Ready(Err(io::ErrorKind::NotConnected.into()));
        };
        Pin::new(stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let DeferredTfoState::Pending(pending) = &self.state {
            let local_addr = pending.local_addr;
            let target = pending.target;
            pending.cancellation.cancel_external();
            self.read_grace_fut = None;
            if let Some(receipt) = self.receipt.take() {
                receipt.complete(Err(OpenFailure::closed()));
            }
            self.state = DeferredTfoState::Failed {
                local_addr,
                target,
                cause: None,
            };
            self.wake_read();
            return Poll::Ready(Ok(()));
        }
        if matches!(self.state, DeferredTfoState::Failed { cause: None, .. }) {
            return Poll::Ready(Ok(()));
        }
        ready!(self.poll_ready(cx, Interest::Write))?;
        let DeferredTfoState::Connected { stream, .. } = &mut self.state else {
            return Poll::Ready(Err(io::ErrorKind::NotConnected.into()));
        };
        Pin::new(stream).poll_shutdown(cx)
    }
}

/// Platform outbound TCP stream that is either already established or deferred for OS TFO
/// `SYN`-with-data on the first application write.
#[derive(Debug)]
pub enum PlatformTcpStream {
    Connected(TokioTcpStream),
    DeferredTfo(Box<DeferredTfoTcpStream>),
}

impl From<TokioTcpStream> for PlatformTcpStream {
    fn from(stream: TokioTcpStream) -> Self {
        Self::Connected(stream)
    }
}

impl PlatformTcpStream {
    /// Returns the local socket address of this TCP stream.
    ///
    /// # Errors
    /// Propagates any underlying OS error from `local_addr`.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Connected(stream) => stream.local_addr(),
            Self::DeferredTfo(stream) => stream.local_addr(),
        }
    }

    /// Returns the remote peer socket address of this TCP stream.
    ///
    /// # Errors
    /// Propagates any underlying OS error from `peer_addr`.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Connected(stream) => stream.peer_addr(),
            Self::DeferredTfo(stream) => stream.peer_addr(),
        }
    }

    /// Borrows the connected socket once any deferred initial bytes have drained.
    #[must_use]
    pub const fn as_tcp_stream(&self) -> Option<&TokioTcpStream> {
        match self {
            Self::Connected(stream) => Some(stream),
            Self::DeferredTfo(stream) => stream.as_tcp_stream(),
        }
    }

    /// Returns `true` if this stream transmitted initial payload via OS TFO `SYN`-with-data.
    #[must_use]
    pub const fn used_tfo_syn_data(&self) -> bool {
        match self {
            Self::Connected(_) => false,
            Self::DeferredTfo(stream) => stream.used_tfo_syn_data(),
        }
    }

    /// Returns `true` when the TCP connection is established.
    #[must_use]
    pub const fn is_connected(&self) -> bool {
        match self {
            Self::Connected(_) => true,
            Self::DeferredTfo(stream) => stream.is_connected(),
        }
    }

    /// Splits this enum into `Ok(TokioTcpStream)` when already connected or `Err(Box<DeferredTfoTcpStream>)`.
    ///
    /// # Errors
    /// Returns `Err(deferred)` when the stream is a deferred TFO stream.
    pub fn into_connected_or_deferred(self) -> Result<TokioTcpStream, Box<DeferredTfoTcpStream>> {
        match self {
            Self::Connected(stream) => Ok(stream),
            Self::DeferredTfo(stream) => Err(stream),
        }
    }
}

impl AsyncRead for PlatformTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Connected(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::DeferredTfo(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for PlatformTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Connected(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::DeferredTfo(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Connected(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
            Self::DeferredTfo(stream) => Pin::new(stream.as_mut()).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Connected(stream) => stream.is_write_vectored(),
            Self::DeferredTfo(stream) => stream.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Connected(stream) => Pin::new(stream).poll_flush(cx),
            Self::DeferredTfo(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Connected(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::DeferredTfo(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

impl crate::RecordPlaintextBudget for DeferredTfoTcpStream {}
impl crate::RecordPlaintextBudget for PlatformTcpStream {}

async fn wait_for_lease_cancel(lease: Option<&crate::PathLease>) {
    if let Some(lease) = lease {
        lease.cancelled().await;
    } else {
        std::future::pending::<()>().await;
    }
}

fn platform_error_to_io_error(err: PlatformNetworkError) -> io::Error {
    match err {
        // Use `ConnectionAborted` rather than `Interrupted` on `AsyncRead`/`AsyncWrite` so
        // Tokio helpers (`write_all`, `read_exact`, `copy_bidirectional`) do not retry EINTR.
        PlatformNetworkError::Cancelled | PlatformNetworkError::NetworkAdmission(_) => {
            io::Error::new(io::ErrorKind::ConnectionAborted, err)
        }
        PlatformNetworkError::DeadlineExceeded => io::Error::new(io::ErrorKind::TimedOut, err),
        other => io::Error::other(other),
    }
}

async fn wait_for_async_tcp_connect(
    stream: &TokioTcpStream,
    deadline: Instant,
    cancellation: &DeferredTfoCancellation,
    path_lease: Option<&crate::PathLease>,
) -> Result<(), (PlatformNetworkError, io::Error)> {
    let lease_cancelled = wait_for_lease_cancel(path_lease);
    tokio::pin!(lease_cancelled);

    loop {
        if cancellation.is_cancelled() {
            let pe = PlatformNetworkError::Cancelled;
            return Err((pe, platform_error_to_io_error(pe)));
        }
        if path_lease.is_some_and(crate::PathLease::is_revoked) {
            let pe = PlatformNetworkError::NetworkAdmission(
                crate::NetworkAdmissionError::StaleCandidate,
            );
            return Err((pe, platform_error_to_io_error(pe)));
        }
        if Instant::now() >= deadline {
            let pe = PlatformNetworkError::DeadlineExceeded;
            return Err((pe, platform_error_to_io_error(pe)));
        }

        let deadline_tokio = tokio::time::Instant::from_std(deadline);
        tokio::select! {
            biased;
            () = cancellation.cancelled() => {
                let pe = PlatformNetworkError::Cancelled;
                return Err((pe, platform_error_to_io_error(pe)));
            }
            () = &mut lease_cancelled => {
                let pe = PlatformNetworkError::NetworkAdmission(
                    crate::NetworkAdmissionError::StaleCandidate,
                );
                return Err((pe, platform_error_to_io_error(pe)));
            }
            () = tokio::time::sleep_until(deadline_tokio) => {
                let pe = PlatformNetworkError::DeadlineExceeded;
                return Err((pe, platform_error_to_io_error(pe)));
            }
            ready = stream.writable() => {
                if let Err(err) = ready {
                    let pe = PlatformNetworkError::Wait { kind: super::PlatformIoErrorKind::from_io_error(&err) };
                    return Err((pe, err));
                }
            }
        }

        match stream.take_error() {
            Ok(Some(err)) => {
                observe_connect_io_error("tfo_wait_so_error", &err);
                let pe = PlatformNetworkError::Connect {
                    kind: super::PlatformIoErrorKind::from_io_error(&err),
                };
                return Err((pe, err));
            }
            Ok(None) => {}
            Err(err) => {
                let pe = PlatformNetworkError::Wait {
                    kind: super::PlatformIoErrorKind::from_io_error(&err),
                };
                return Err((pe, err));
            }
        }

        match stream.peer_addr() {
            Ok(_) => return Ok(()),
            Err(err) if is_connect_pending(&err) => {
                // Clear cached Tokio write readiness before looping to avoid busy-spinning.
                let _ = stream.try_io(tokio::io::Interest::WRITABLE, || {
                    Err::<(), io::Error>(io::ErrorKind::WouldBlock.into())
                });
            }
            Err(err) => {
                observe_connect_io_error("tfo_wait_peer_addr", &err);
                let pe = PlatformNetworkError::Connect {
                    kind: super::PlatformIoErrorKind::from_io_error(&err),
                };
                return Err((pe, err));
            }
        }
    }
}

async fn fallback_standard_async_connect(
    socket: Socket,
    target: SocketAddr,
    deadline: Instant,
    tcp_no_delay: bool,
    cancellation: &DeferredTfoCancellation,
    path: &DeferredPath,
) -> Result<TokioTcpStream, (PlatformNetworkError, io::Error)> {
    if let Err(err) = socket.set_nonblocking(true) {
        let pe = PlatformNetworkError::Finalize {
            kind: super::PlatformIoErrorKind::from_io_error(&err),
        };
        return Err((pe, err));
    }
    path.before_connect(cancellation, deadline)?;
    let immediately_connected = match socket.connect(&SockAddr::from(target)) {
        Ok(()) => true,
        Err(err) if is_connect_pending(&err) => false,
        Err(err) => {
            observe_connect_io_error("tfo_fallback_connect", &err);
            let pe = PlatformNetworkError::Connect {
                kind: super::PlatformIoErrorKind::from_io_error(&err),
            };
            return Err((pe, err));
        }
    };
    let std_stream: StdTcpStream = socket.into();
    let stream = TokioTcpStream::from_std(std_stream).map_err(|err| {
        (
            PlatformNetworkError::Finalize {
                kind: super::PlatformIoErrorKind::from_io_error(&err),
            },
            err,
        )
    })?;
    if !immediately_connected {
        wait_for_async_tcp_connect(&stream, deadline, cancellation, path.lease()).await?;
    }
    stream.set_nodelay(tcp_no_delay).map_err(|err| {
        (
            PlatformNetworkError::Finalize {
                kind: super::PlatformIoErrorKind::from_io_error(&err),
            },
            err,
        )
    })?;
    Ok(stream)
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn is_darwin_tfo_fallback_errno(err: &io::Error) -> bool {
    // Darwin `<sys/errno.h>`: EINVAL=22, EOPNOTSUPP/ENOTSUP=45, ENOSYS=78.
    matches!(err.raw_os_error(), Some(22 | 45 | 78))
        || matches!(
            err.kind(),
            io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput
        )
}

#[cfg(target_os = "freebsd")]
fn is_freebsd_tfo_fallback_errno(err: &io::Error) -> bool {
    // FreeBSD `<sys/errno.h>`: EINVAL=22, EOPNOTSUPP=45, ENOTCONN=57, ENOSYS=78.
    matches!(err.raw_os_error(), Some(22 | 45 | 57 | 78))
        || matches!(
            err.kind(),
            io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput | io::ErrorKind::NotConnected
        )
}

#[cfg(windows)]
enum WindowsConnectExStep {
    Connected {
        socket: Socket,
        bytes_sent: usize,
        used_connect_ex: bool,
    },
    FallbackStandard {
        socket: Socket,
        reason: String,
    },
    Failed(io::Error),
}

#[cfg(windows)]
fn finalize_tokio_tcp_stream(
    socket: Socket,
    tcp_no_delay: bool,
) -> Result<TokioTcpStream, (PlatformNetworkError, io::Error)> {
    socket.set_nonblocking(true).map_err(|err| {
        (
            PlatformNetworkError::Finalize {
                kind: super::PlatformIoErrorKind::from_io_error(&err),
            },
            err,
        )
    })?;
    let std_stream: StdTcpStream = socket.into();
    let stream = TokioTcpStream::from_std(std_stream).map_err(|err| {
        (
            PlatformNetworkError::Finalize {
                kind: super::PlatformIoErrorKind::from_io_error(&err),
            },
            err,
        )
    })?;
    stream.set_nodelay(tcp_no_delay).map_err(|err| {
        (
            PlatformNetworkError::Finalize {
                kind: super::PlatformIoErrorKind::from_io_error(&err),
            },
            err,
        )
    })?;
    Ok(stream)
}

#[cfg(windows)]
fn map_windows_connect_ex_error(
    err: io::Error,
    deadline: Instant,
    cancellation: &DeferredTfoCancellation,
    cancel_flag: &AtomicBool,
    path_lease: Option<&crate::PathLease>,
) -> (PlatformNetworkError, io::Error) {
    observe_connect_io_error("windows_connect_ex", &err);
    if path_lease.is_some_and(crate::PathLease::is_revoked) {
        let pe =
            PlatformNetworkError::NetworkAdmission(crate::NetworkAdmissionError::StaleCandidate);
        return (pe, platform_error_to_io_error(pe));
    }
    if err.kind() == io::ErrorKind::Interrupted
        && (cancellation.is_cancelled() || cancel_flag.load(Ordering::Acquire))
    {
        let pe = PlatformNetworkError::Cancelled;
        return (pe, platform_error_to_io_error(pe));
    }
    if err.kind() == io::ErrorKind::TimedOut && Instant::now() >= deadline {
        let pe = PlatformNetworkError::DeadlineExceeded;
        return (pe, platform_error_to_io_error(pe));
    }
    (
        PlatformNetworkError::Connect {
            kind: super::PlatformIoErrorKind::from_io_error(&err),
        },
        err,
    )
}

#[cfg(windows)]
fn run_windows_connect_ex_blocking(
    socket: Socket,
    target: SocketAddr,
    payload: &[u8],
    deadline: Instant,
    cancel_flag: &AtomicBool,
    cancellation: &DeferredTfoCancellation,
    path_lease: Option<&crate::PathLease>,
) -> WindowsConnectExStep {
    let is_cancelled = || {
        cancel_flag.load(Ordering::Acquire)
            || cancellation.is_cancelled()
            || path_lease.is_some_and(crate::PathLease::is_revoked)
    };
    match weneed_network_source::connect_windows_tfo_blocking(
        socket.as_socket(),
        target,
        payload,
        deadline,
        &is_cancelled,
    ) {
        Ok(res) => WindowsConnectExStep::Connected {
            socket,
            bytes_sent: res.bytes_sent,
            used_connect_ex: res.used_connect_ex,
        },
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput
            ) =>
        {
            WindowsConnectExStep::FallbackStandard {
                socket,
                reason: err.to_string(),
            }
        }
        Err(err) => WindowsConnectExStep::Failed(err),
    }
}

#[cfg(windows)]
async fn execute_windows_tfo_connect(
    pending: PendingTfoSocket,
    payload: Bytes,
    cancel_flag: Arc<AtomicBool>,
) -> Result<ConnectOutcome, (PlatformNetworkError, io::Error)> {
    let PendingTfoSocket {
        platform,
        socket,
        target,
        local_addr: _,
        deadline,
        tcp_no_delay,
        path,
        egress_meta,
        cancellation,
    } = pending;

    let payload_non_empty = !payload.is_empty();
    let cancel_for_blocking = cancellation.clone();
    let worker_path = path.clone();
    let flag_for_blocking = Arc::clone(&cancel_flag);
    let step = tokio::task::spawn_blocking(move || {
        // A saturated blocking pool can keep this attempt queued across a
        // route change. Validate after dequeue, just before ConnectEx.
        worker_path.before_connect(&cancel_for_blocking, deadline)?;
        Ok::<_, (PlatformNetworkError, io::Error)>(run_windows_connect_ex_blocking(
            socket,
            target,
            &payload,
            deadline,
            &flag_for_blocking,
            &cancel_for_blocking,
            worker_path.lease(),
        ))
    })
    .await
    .map_err(|join_err| {
        (
            PlatformNetworkError::Cancelled,
            io::Error::new(io::ErrorKind::ConnectionAborted, join_err),
        )
    })??;

    match step {
        WindowsConnectExStep::Connected {
            socket,
            bytes_sent,
            used_connect_ex,
        } => {
            let stream = finalize_tokio_tcp_stream(socket, tcp_no_delay)?;
            Ok(ConnectOutcome {
                stream,
                bytes_sent,
                used_tfo_syn_data: payload_non_empty && used_connect_ex && bytes_sent > 0,
                path,
                egress_meta,
            })
        }
        WindowsConnectExStep::FallbackStandard { socket, reason } => {
            platform.emit_dial_warning_once(&format!(
                "Windows ConnectEx TFO unavailable ({reason}); falling back to standard TCP connect"
            ));
            let stream = fallback_standard_async_connect(
                socket,
                target,
                deadline,
                tcp_no_delay,
                &cancellation,
                &path,
            )
            .await?;
            Ok(ConnectOutcome {
                stream,
                bytes_sent: 0,
                used_tfo_syn_data: false,
                path,
                egress_meta,
            })
        }
        WindowsConnectExStep::Failed(err) => Err(map_windows_connect_ex_error(
            err,
            deadline,
            &cancellation,
            &cancel_flag,
            path.lease(),
        )),
    }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
async fn execute_darwin_tfo_connect(
    pending: PendingTfoSocket,
    payload: Bytes,
) -> Result<ConnectOutcome, (PlatformNetworkError, io::Error)> {
    let PendingTfoSocket {
        platform,
        socket,
        target,
        local_addr: _,
        deadline,
        tcp_no_delay,
        path,
        egress_meta,
        cancellation,
    } = pending;

    let payload_non_empty = !payload.is_empty();
    match weneed_network_source::darwin::connect_darwin_tfo_fd(
        socket.as_raw_fd(),
        target,
        &payload,
    ) {
        Ok(outcome) => {
            let (immediately_connected, bytes_sent) = match outcome {
                weneed_network_source::TfoConnectOutcome::Connected { bytes_sent } => {
                    (true, bytes_sent)
                }
                weneed_network_source::TfoConnectOutcome::InProgress { bytes_sent } => {
                    (false, bytes_sent)
                }
            };
            let std_stream: StdTcpStream = socket.into();
            let stream = TokioTcpStream::from_std(std_stream).map_err(|err| {
                (
                    PlatformNetworkError::Finalize {
                        kind: super::PlatformIoErrorKind::from_io_error(&err),
                    },
                    err,
                )
            })?;
            if !immediately_connected {
                wait_for_async_tcp_connect(&stream, deadline, &cancellation, path.lease())
                    .await?;
            }
            stream.set_nodelay(tcp_no_delay).map_err(|err| {
                (
                    PlatformNetworkError::Finalize {
                        kind: super::PlatformIoErrorKind::from_io_error(&err),
                    },
                    err,
                )
            })?;
            Ok(ConnectOutcome {
                stream,
                bytes_sent,
                used_tfo_syn_data: payload_non_empty && bytes_sent > 0,
                path,
                egress_meta,
            })
        }
        Err(err) if is_darwin_tfo_fallback_errno(&err) => {
            platform.emit_dial_warning_once(&format!(
                "Darwin connectx TFO unavailable ({err}); falling back to standard TCP connect"
            ));
            let stream = fallback_standard_async_connect(
                socket,
                target,
                deadline,
                tcp_no_delay,
                &cancellation,
                &path,
            )
            .await?;
            Ok(ConnectOutcome {
                stream,
                bytes_sent: 0,
                used_tfo_syn_data: false,
                path,
                egress_meta,
            })
        }
        Err(err) => {
            observe_connect_io_error("darwin_connectx_tfo", &err);
            let pe = PlatformNetworkError::Connect {
                kind: super::PlatformIoErrorKind::from_io_error(&err),
            };
            Err((pe, err))
        }
    }
}

#[cfg(target_os = "freebsd")]
async fn execute_freebsd_tfo_connect(
    pending: PendingTfoSocket,
    payload: Bytes,
) -> Result<ConnectOutcome, (PlatformNetworkError, io::Error)> {
    let PendingTfoSocket {
        platform,
        socket,
        target,
        local_addr: _,
        deadline,
        tcp_no_delay,
        path,
        egress_meta,
        cancellation,
    } = pending;

    let payload_non_empty = !payload.is_empty();
    match weneed_network_source::freebsd::connect_freebsd_tfo_fd(
        socket.as_raw_fd(),
        target,
        &payload,
    ) {
        Ok(outcome) => {
            let (immediately_connected, bytes_sent) = match outcome {
                weneed_network_source::TfoConnectOutcome::Connected { bytes_sent } => {
                    (true, bytes_sent)
                }
                weneed_network_source::TfoConnectOutcome::InProgress { bytes_sent } => {
                    (false, bytes_sent)
                }
            };
            let std_stream: StdTcpStream = socket.into();
            let stream = TokioTcpStream::from_std(std_stream).map_err(|err| {
                (
                    PlatformNetworkError::Finalize {
                        kind: super::PlatformIoErrorKind::from_io_error(&err),
                    },
                    err,
                )
            })?;
            if !immediately_connected {
                wait_for_async_tcp_connect(&stream, deadline, &cancellation, path.lease())
                    .await?;
            }
            stream.set_nodelay(tcp_no_delay).map_err(|err| {
                (
                    PlatformNetworkError::Finalize {
                        kind: super::PlatformIoErrorKind::from_io_error(&err),
                    },
                    err,
                )
            })?;
            Ok(ConnectOutcome {
                stream,
                bytes_sent,
                used_tfo_syn_data: payload_non_empty && bytes_sent > 0,
                path,
                egress_meta,
            })
        }
        Err(err) if is_freebsd_tfo_fallback_errno(&err) => {
            platform.emit_dial_warning_once(&format!(
                "FreeBSD sendto TFO unavailable ({err}); falling back to standard TCP connect"
            ));
            let stream = fallback_standard_async_connect(
                socket,
                target,
                deadline,
                tcp_no_delay,
                &cancellation,
                &path,
            )
            .await?;
            Ok(ConnectOutcome {
                stream,
                bytes_sent: 0,
                used_tfo_syn_data: false,
                path,
                egress_meta,
            })
        }
        Err(err) => {
            observe_connect_io_error("freebsd_sendto_tfo", &err);
            let pe = PlatformNetworkError::Connect {
                kind: super::PlatformIoErrorKind::from_io_error(&err),
            };
            Err((pe, err))
        }
    }
}

async fn execute_tfo_connect(
    pending: PendingTfoSocket,
    payload: Bytes,
    cancel_flag: Arc<AtomicBool>,
) -> Result<ConnectOutcome, (PlatformNetworkError, io::Error)> {
    if let Err(pe) = pending.check_lifetime() {
        return Err((pe, platform_error_to_io_error(pe)));
    }
    pending
        .platform
        .inner
        .counters
        .connects_started
        .fetch_add(1, Ordering::AcqRel);

    #[cfg(windows)]
    {
        execute_windows_tfo_connect(pending, payload, cancel_flag).await
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        let _ = cancel_flag;
        execute_darwin_tfo_connect(pending, payload).await
    }
    #[cfg(target_os = "freebsd")]
    {
        let _ = cancel_flag;
        execute_freebsd_tfo_connect(pending, payload).await
    }
    #[cfg(not(any(
        windows,
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    )))]
    {
        let _ = (payload, cancel_flag);
        let PendingTfoSocket {
            socket,
            target,
            deadline,
            tcp_no_delay,
            path,
            egress_meta,
            cancellation,
            ..
        } = pending;
        let stream = fallback_standard_async_connect(
            socket,
            target,
            deadline,
            tcp_no_delay,
            &cancellation,
            &path,
        )
        .await?;
        Ok(ConnectOutcome {
            stream,
            bytes_sent: 0,
            used_tfo_syn_data: false,
            path,
            egress_meta,
        })
    }
}

const _: () = {
    const fn assert_send_unpin<T: Send + Unpin>() {}
    assert_send_unpin::<DeferredTfoTcpStream>();
    assert_send_unpin::<PlatformTcpStream>();
};

#[cfg(test)]
mod admission_tests;

#[cfg(test)]
mod ownership_tests;

#[cfg(test)]
mod tests {
    #[cfg(windows)]
    use std::pin::Pin;
    #[cfg(windows)]
    use std::sync::Arc;
    #[cfg(windows)]
    use std::sync::atomic::{AtomicBool, Ordering};
    #[cfg(windows)]
    use std::task::{Context, Poll, Waker};
    #[cfg(windows)]
    use std::time::{Duration, Instant};

    #[cfg(windows)]
    use tokio::{
        io::{AsyncRead as _, AsyncReadExt as _, AsyncWrite as _, AsyncWriteExt as _, ReadBuf},
        net::TcpListener,
        sync::watch,
    };
    #[cfg(windows)]
    use weneed_reality_server_flight::CancellationToken;
    use weneed_routing_core::{NetworkSelectionPlan, NetworkSelectionStrategy};

    #[cfg(windows)]
    use crate::anti_dpi::MaybeAntiDpiTcpStream;
    use crate::platform_network::{OutboundDialConfig, PlatformNetwork};
    #[cfg(windows)]
    use crate::platform_network::{PlatformNetworkPurpose, PlatformTcpStream};

    fn tfo_platform_network() -> PlatformNetwork {
        PlatformNetwork::default().with_outbound_dial(OutboundDialConfig {
            tcp_fast_open: Some(true),
            ..OutboundDialConfig::default()
        })
    }

    #[test]
    fn deferred_tfo_suppression_rules() {
        let net_tfo = tfo_platform_network();
        #[cfg(any(windows, target_os = "macos", target_os = "ios", target_os = "freebsd"))]
        {
            assert!(net_tfo.should_use_deferred_tfo(false, false));
            assert!(!net_tfo.should_use_deferred_tfo(true, false));
            assert!(!net_tfo.should_use_deferred_tfo(false, true));
            assert!(!net_tfo.should_use_deferred_tfo(true, true));
        }
        #[cfg(not(any(windows, target_os = "macos", target_os = "ios", target_os = "freebsd")))]
        {
            assert!(!net_tfo.should_use_deferred_tfo(false, false));
        }

        // Disabled when tcp_fast_open is None or Some(false).
        assert!(!PlatformNetwork::default().should_use_deferred_tfo(false, false));
        let net_off = PlatformNetwork::default().with_outbound_dial(OutboundDialConfig {
            tcp_fast_open: Some(false),
            ..OutboundDialConfig::default()
        });
        assert!(!net_off.should_use_deferred_tfo(false, false));

        // Suppressed when networkSelection is Hybrid or Fallback, allowed for Default.
        for (strategy, expect_deferred) in [
            (NetworkSelectionStrategy::Hybrid, false),
            (NetworkSelectionStrategy::Fallback, false),
            (
                NetworkSelectionStrategy::Default,
                cfg!(any(
                    windows,
                    target_os = "macos",
                    target_os = "ios",
                    target_os = "freebsd"
                )),
            ),
        ] {
            let net_ns = PlatformNetwork::default().with_outbound_dial(OutboundDialConfig {
                tcp_fast_open: Some(true),
                network_selection: Some(NetworkSelectionPlan {
                    strategy,
                    types: None,
                    fallback_types: None,
                    fallback_delay_ms: 300,
                }),
                ..OutboundDialConfig::default()
            });
            assert_eq!(
                net_ns.should_use_deferred_tfo(false, false),
                expect_deferred,
                "unexpected deferred TFO eligibility for strategy {strategy:?}"
            );
        }
    }

    #[cfg(windows)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn windows_deferred_tfo_client_speaks_first_echo_and_addrs() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind listener");
        let target = listener.local_addr().expect("listener addr");

        let first_msg = b"CLIENT-SPEAKS-FIRST-TFO-SYN-DATA";
        let second_msg = b"SECOND-WRITE-AFTER-CONNECT";
        let server = tokio::spawn(async move {
            let (mut srv, _) = listener.accept().await.expect("accept");
            let mut got1 = vec![0_u8; first_msg.len()];
            srv.read_exact(&mut got1).await.expect("read first");
            assert_eq!(got1.as_slice(), first_msg);
            srv.write_all(b"REPLY-1").await.expect("write reply 1");

            let mut got2 = vec![0_u8; second_msg.len()];
            srv.read_exact(&mut got2).await.expect("read second");
            assert_eq!(got2.as_slice(), second_msg);
            srv.write_all(b"REPLY-2").await.expect("write reply 2");
        });

        let net = tfo_platform_network();
        let cancel = CancellationToken::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        let (stream, _lease) = net
            .connect_tcp_platform_event_with_lease_scoped(
                PlatformNetworkPurpose::FreedomTcp,
                target,
                None,
                deadline,
                &cancel,
                None,
                false,
                false,
            )
            .await
            .expect("prepare deferred TFO stream");

        assert!(
            matches!(stream, PlatformTcpStream::DeferredTfo(_)),
            "expected DeferredTfo stream on Windows with tcpFastOpen=true"
        );
        assert!(!stream.is_connected());
        assert!(!stream.used_tfo_syn_data());
        assert!(stream.as_tcp_stream().is_none());

        // local_addr and peer_addr must work BEFORE first write.
        let pre_local = stream.local_addr().expect("pre-connect local_addr");
        assert_ne!(pre_local.port(), 0);
        assert_eq!(stream.peer_addr().expect("pre-connect peer_addr"), target);

        let mut wrapped = MaybeAntiDpiTcpStream::wrap_platform(stream, None);
        assert!(wrapped.connected_tcp_stream().is_none());

        // First write triggers Windows ConnectEx with SYN+data.
        wrapped.write_all(first_msg).await.expect("write first");
        wrapped.flush().await.expect("commit first TFO write");
        assert!(
            wrapped.used_tfo_syn_data(),
            "expected used_tfo_syn_data == true"
        );
        assert!(wrapped.connected_tcp_stream().is_some());

        // local_addr and peer_addr must work AFTER first write (SO_UPDATE_CONNECT_CONTEXT).
        let post_local = wrapped.local_addr().expect("post-connect local_addr");
        assert_eq!(post_local.port(), pre_local.port());
        assert_eq!(wrapped.peer_addr().expect("post-connect peer_addr"), target);

        let mut r1 = [0_u8; 7];
        wrapped.read_exact(&mut r1).await.expect("read reply 1");
        assert_eq!(&r1, b"REPLY-1");

        wrapped.write_all(second_msg).await.expect("write second");
        let mut r2 = [0_u8; 7];
        wrapped.read_exact(&mut r2).await.expect("read reply 2");
        assert_eq!(&r2, b"REPLY-2");

        wrapped.shutdown().await.expect("shutdown");
        server.await.expect("server join");

        let report = net.report();
        assert_eq!(report.sockets_created(), 1);
        assert_eq!(report.sockets_bound(), 1);
        assert_eq!(report.connects_started(), 1);
        assert_eq!(report.connects_completed(), 1);
        assert_eq!(report.failures(), 0);
    }

    #[cfg(windows)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn windows_deferred_tfo_copy_bidirectional_write_beats_read_grace() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind listener");
        let target = listener.local_addr().expect("listener addr");

        let payload = b"BIDI-CLIENT-FIRST-PAYLOAD-1234567890";
        let server = tokio::spawn(async move {
            let (mut srv, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0_u8; payload.len()];
            srv.read_exact(&mut buf).await.expect("server read");
            assert_eq!(buf.as_slice(), payload);
            srv.write_all(b"BIDI-SERVER-ECHO").await.expect("server write");
            srv.shutdown().await.expect("server shutdown");
        });

        let net = tfo_platform_network();
        let cancel = CancellationToken::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut outbound = net
            .connect_tcp_platform_event(
                PlatformNetworkPurpose::FreedomTcp,
                target,
                None,
                deadline,
                &cancel,
                false,
            )
            .await
            .expect("prepare deferred TFO");

        let (mut local_client, mut bridge_side) = tokio::io::duplex(4096);
        // Pre-fill client payload before copy_bidirectional starts so poll_write wins against 50ms poll_read grace.
        local_client.write_all(payload).await.expect("write duplex");
        local_client.shutdown().await.expect("shutdown duplex write");

        let (copied_to_out, copied_to_in) =
            tokio::io::copy_bidirectional(&mut bridge_side, &mut outbound)
                .await
                .expect("copy_bidirectional");
        assert_eq!(copied_to_out, u64::try_from(payload.len()).unwrap());
        assert_eq!(copied_to_in, 16);
        assert!(
            outbound.used_tfo_syn_data(),
            "poll_write in copy_bidirectional must beat 50ms poll_read grace timer and use TFO SYN+data"
        );

        let mut echoed = Vec::new();
        local_client.read_to_end(&mut echoed).await.expect("read duplex echo");
        assert_eq!(echoed.as_slice(), b"BIDI-SERVER-ECHO");
        server.await.expect("server join");
    }

    #[cfg(windows)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn windows_deferred_tfo_server_speaks_first_banner_no_deadlock() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind listener");
        let target = listener.local_addr().expect("listener addr");

        let banner = b"SSH-2.0-TFO-BANNER-TEST\r\n";
        let server = tokio::spawn(async move {
            let (mut srv, _) = listener.accept().await.expect("accept");
            srv.write_all(banner).await.expect("write banner");
            let mut reply = [0_u8; 4];
            srv.read_exact(&mut reply).await.expect("read client ack");
            assert_eq!(&reply, b"PONG");
        });

        let net = tfo_platform_network();
        let cancel = CancellationToken::new();
        let (_wake_tx, wake_rx) = watch::channel(false);
        let deadline = Instant::now() + Duration::from_secs(5);
        let (mut stream, _) = net
            .connect_tcp_platform_for_query_scoped(
                PlatformNetworkPurpose::FreedomTcp,
                target,
                None,
                deadline,
                &cancel,
                wake_rx,
                None,
                false,
            )
            .await
            .expect("prepare deferred TFO");

        // Client NEVER writes first; 50ms read grace timer must trigger 0-byte connect.
        let started = Instant::now();
        let mut got = vec![0_u8; banner.len()];
        stream.read_exact(&mut got).await.expect("read banner");
        assert_eq!(got.as_slice(), banner);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "banner flow took too long: {:?}",
            started.elapsed()
        );
        assert!(stream.is_connected());
        assert!(
            !stream.used_tfo_syn_data(),
            "0-byte read-grace connect must report used_tfo_syn_data == false"
        );

        stream.write_all(b"PONG").await.expect("write ack");
        server.await.expect("server join");
    }

    #[cfg(windows)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn windows_deferred_tfo_cancellation_while_pending() {
        let reserved = crate::test_support::ReservedClosedTcpEndpoint::reserve_loopback_ipv4();
        let closed_target = reserved.addr();

        let net = tfo_platform_network();

        // 1. Cancel while Pending (before first write/read).
        let cancel_pending = CancellationToken::new();
        let (_tx1, rx1) = watch::channel(false);
        let (mut s1, _) = net
            .connect_tcp_platform_for_query_scoped(
                PlatformNetworkPurpose::FreedomTcp,
                closed_target,
                None,
                Instant::now() + Duration::from_secs(5),
                &cancel_pending,
                rx1,
                None,
                false,
            )
            .await
            .expect("prepare pending stream");
        cancel_pending.cancel();
        let err1 = s1
            .write_all(b"SHOULD-NOT-CONNECT")
            .await
            .expect_err("cancelled pending stream must fail on write");
        assert_eq!(err1.kind(), std::io::ErrorKind::ConnectionAborted);

        // 2. Cancel during read-grace wait while Pending (must wake immediately, not wait full grace).
        let cancel_grace = CancellationToken::new();
        let (_tx2, rx2) = watch::channel(false);
        let (mut s2, _) = net
            .connect_tcp_platform_for_query_scoped(
                PlatformNetworkPurpose::FreedomTcp,
                closed_target,
                None,
                Instant::now() + Duration::from_secs(5),
                &cancel_grace,
                rx2,
                None,
                false,
            )
            .await
            .expect("prepare grace stream");
        if let PlatformTcpStream::DeferredTfo(ref mut d) = s2 {
            d.set_read_grace(Duration::from_secs(5));
        }
        let mut buf = [0_u8; 8];
        std::future::poll_fn(|cx| {
            let mut read = ReadBuf::new(&mut buf);
            assert!(Pin::new(&mut s2).poll_read(cx, &mut read).is_pending());
            Poll::Ready(())
        })
        .await;
        cancel_grace.cancel();
        let err2 = tokio::time::timeout(Duration::from_secs(20), s2.read(&mut buf))
            .await
            .expect("grace cancellation must wake the reader")
            .expect_err("cancelled grace stream must fail on read");
        assert_eq!(err2.kind(), std::io::ErrorKind::ConnectionAborted);
        assert_eq!(net.report().connects_started(), 0);
        drop(reserved);
    }

    #[cfg(windows)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn windows_deferred_tfo_cancellation_and_drop_during_connect() {
        let reserved = crate::test_support::ReservedClosedTcpEndpoint::reserve_loopback_ipv4();
        let closed_target = reserved.addr();

        let net = tfo_platform_network();

        // 1. Cancel mid-connect (in-flight Windows ConnectEx CancelIoEx teardown).
        let cancel_inflight = CancellationToken::new();
        let (_tx3, rx3) = watch::channel(false);
        let (mut s3, _) = net
            .connect_tcp_platform_for_query_scoped(
                PlatformNetworkPurpose::FreedomTcp,
                closed_target,
                None,
                Instant::now() + Duration::from_secs(5),
                &cancel_inflight,
                rx3,
                None,
                false,
            )
            .await
            .expect("prepare inflight stream");
        assert_cancel_after_admission(&mut s3, &cancel_inflight).await;

        // 2. Drop while in-flight connect cleanly signals cancel_flag and releases resources.
        let cancel_drop = CancellationToken::new();
        let (_tx4, rx4) = watch::channel(false);
        let (mut s4, _) = net
            .connect_tcp_platform_for_query_scoped(
                PlatformNetworkPurpose::FreedomTcp,
                closed_target,
                None,
                Instant::now() + Duration::from_secs(5),
                &cancel_drop,
                rx4,
                None,
                false,
            )
            .await
            .expect("prepare drop stream");
        s4.write_all(b"DROP-WHILE-CONNECTING")
            .await
            .expect("admit first write");
        let (flag, stop) = match &s4 {
            PlatformTcpStream::DeferredTfo(stream) => match &stream.state {
                super::DeferredTfoState::Connecting(conn) => {
                    (Arc::clone(&conn.cancel_flag), conn.cancellation.clone())
                }
                _ => panic!("expected an in-flight connect"),
            },
            PlatformTcpStream::Connected(_) => panic!("expected deferred TCP"),
        };
        drop(s4);
        assert!(flag.load(Ordering::Acquire));
        assert!(stop.is_cancelled());
        drop(reserved);
    }

    #[cfg(windows)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn windows_deferred_tfo_suppressed_returns_already_connected_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind listener");
        let target = listener.local_addr().expect("listener addr");
        let accept_task = tokio::spawn(async move {
            for _ in 0..4 {
                let _ = listener.accept().await.expect("accept");
            }
        });

        let net_tfo = tfo_platform_network();
        let cancel = CancellationToken::new();
        let deadline = Instant::now() + Duration::from_secs(5);

        // 1. anti_dpi_active == true -> Connected (not DeferredTfo).
        let (s_anti, _) = net_tfo
            .connect_tcp_platform_event_with_lease_scoped(
                PlatformNetworkPurpose::FreedomTcp,
                target,
                None,
                deadline,
                &cancel,
                None,
                true,
                false,
            )
            .await
            .expect("connect with anti_dpi_active");
        assert!(matches!(s_anti, PlatformTcpStream::Connected(_)));
        assert!(s_anti.is_connected());

        // 2. is_multi_candidate_race == true -> Connected (not DeferredTfo).
        let (s_race, _) = net_tfo
            .connect_tcp_platform_event_with_lease_scoped(
                PlatformNetworkPurpose::FreedomTcp,
                target,
                None,
                deadline,
                &cancel,
                None,
                false,
                true,
            )
            .await
            .expect("connect with is_multi_candidate_race");
        assert!(matches!(s_race, PlatformTcpStream::Connected(_)));

        // 3. networkSelection Hybrid -> Connected (not DeferredTfo).
        let net_hybrid = PlatformNetwork::default().with_outbound_dial(OutboundDialConfig {
            tcp_fast_open: Some(true),
            network_selection: Some(NetworkSelectionPlan {
                strategy: NetworkSelectionStrategy::Hybrid,
                types: None,
                fallback_types: None,
                fallback_delay_ms: 300,
            }),
            ..OutboundDialConfig::default()
        });
        let (s_hybrid, _) = net_hybrid
            .connect_tcp_platform_event_with_lease_scoped(
                PlatformNetworkPurpose::FreedomTcp,
                target,
                None,
                deadline,
                &cancel,
                None,
                false,
                false,
            )
            .await
            .expect("connect with hybrid networkSelection");
        assert!(matches!(s_hybrid, PlatformTcpStream::Connected(_)));

        // 4. networkSelection Fallback -> Connected (not DeferredTfo).
        let net_fallback = PlatformNetwork::default().with_outbound_dial(OutboundDialConfig {
            tcp_fast_open: Some(true),
            network_selection: Some(NetworkSelectionPlan {
                strategy: NetworkSelectionStrategy::Fallback,
                types: None,
                fallback_types: None,
                fallback_delay_ms: 300,
            }),
            ..OutboundDialConfig::default()
        });
        let (s_fallback, _) = net_fallback
            .connect_tcp_platform_event_with_lease_scoped(
                PlatformNetworkPurpose::FreedomTcp,
                target,
                None,
                deadline,
                &cancel,
                None,
                false,
                false,
            )
            .await
            .expect("connect with fallback networkSelection");
        assert!(matches!(s_fallback, PlatformTcpStream::Connected(_)));

        drop((s_anti, s_race, s_hybrid, s_fallback));
        accept_task.await.expect("accept task");
    }

    #[cfg(all(windows, feature = "experimental-vless-raw-async"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn windows_deferred_tfo_xhttp_dial_accounts_for_one_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind listener");
        let target = listener.local_addr().expect("listener addr");
        let server = tokio::spawn(async move {
            let (mut srv, _) = listener.accept().await.expect("accept");
            let mut got = [0_u8; 10];
            srv.read_exact(&mut got).await.expect("read");
            assert_eq!(&got, b"NATIVE-TFO");
            srv.write_all(b"OK").await.expect("write");
        });

        let net = tfo_platform_network();
        let cancel = CancellationToken::new();
        let mut stream = net
            .connect_tcp_platform_event(
                PlatformNetworkPurpose::VlessRawTcp,
                target,
                None,
                Instant::now() + Duration::from_secs(5),
                &cancel,
                false,
            )
            .await
            .expect("native deferred TFO");
        assert!(matches!(stream, PlatformTcpStream::DeferredTfo(_)));

        stream.write_all(b"NATIVE-TFO").await.expect("write");
        let mut reply = [0_u8; 2];
        stream
            .read_exact(&mut reply)
            .await
            .expect("read drives the admitted write");
        assert!(stream.used_tfo_syn_data());
        assert_eq!(&reply, b"OK");
        server.await.expect("server join");
        let report = net.report();
        assert_eq!(report.sockets_created(), 1);
        assert_eq!(report.policy_calls(), 1);
        assert_eq!(report.failures(), 0);
    }

    #[cfg(windows)]
    async fn assert_cancel_after_admission(
        stream: &mut PlatformTcpStream,
        cancel: &CancellationToken,
    ) {
        stream
            .write_all(b"CANCEL-MID-CONNECT")
            .await
            .expect("accept initial payload");
        assert!(!stream.is_connected());
        cancel.cancel();
        let failure = tokio::time::timeout(Duration::from_secs(20), stream.flush())
            .await
            .expect("in-flight cancellation must resolve")
            .expect_err("cancellation must fail the first flush");
        assert_eq!(failure.kind(), std::io::ErrorKind::ConnectionAborted);
        let next = stream
            .write(b"must fail")
            .await
            .expect_err("terminal cancellation");
        assert_eq!(next.kind(), failure.kind());
    }

    #[cfg(windows)]
    struct FlagWaker(AtomicBool);

    #[cfg(windows)]
    impl std::task::Wake for FlagWaker {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
    }

    #[cfg(windows)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn windows_deferred_tfo_flush_and_empty_write_during_write_connect_no_duplicate_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind listener");
        let target = listener.local_addr().expect("listener addr");

        let payload = b"EXACT-SINGLE-DELIVERY-TFO-PAYLOAD";
        let server = tokio::spawn(async move {
            let (mut srv, _) = listener.accept().await.expect("accept");
            let mut received = Vec::new();
            srv.read_to_end(&mut received).await.expect("read to end");
            assert_eq!(
                received.as_slice(),
                payload,
                "server must receive payload exactly once with zero duplication"
            );
        });

        let net = tfo_platform_network();
        let cancel = CancellationToken::new();
        let stream = net
            .connect_tcp_platform_event(
                PlatformNetworkPurpose::FreedomTcp,
                target,
                None,
                Instant::now() + Duration::from_secs(5),
                &cancel,
                false,
            )
            .await
            .expect("prepare deferred TFO");
        let mut deferred = stream
            .into_connected_or_deferred()
            .expect_err("expected deferred TFO stream");

        std::future::poll_fn(|cx| {
            let first = Pin::new(deferred.as_mut()).poll_write(cx, payload);
            assert!(matches!(first, Poll::Ready(Ok(n)) if n == payload.len()));
            let empty = Pin::new(deferred.as_mut()).poll_write(cx, &[]);
            assert!(matches!(empty, Poll::Ready(Ok(0))));
            Poll::Ready(())
        })
        .await;
        deferred
            .flush()
            .await
            .expect("flush drives write-initiated connect");
        assert!(deferred.used_tfo_syn_data());
        deferred.shutdown().await.expect("shutdown");
        server.await.expect("server join");
    }

    #[cfg(windows)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn windows_deferred_tfo_read_connect_wakes_parked_flush_and_shutdown_and_split() {
        // Exercise reader, flusher and shutdown registration on the same connect.
        for test_shutdown in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind listener");
            let target = listener.local_addr().expect("listener addr");
            let server = tokio::spawn(async move {
                let (mut srv, _) = listener.accept().await.expect("accept");
                srv.write_all(b"HI").await.expect("send banner");
            });

            let net = tfo_platform_network();
            let cancel = CancellationToken::new();
            let stream = net
                .connect_tcp_platform_event(
                    PlatformNetworkPurpose::FreedomTcp,
                    target,
                    None,
                    Instant::now() + Duration::from_secs(5),
                    &cancel,
                    false,
                )
                .await
                .expect("prepare deferred TFO");
            let mut deferred = stream
                .into_connected_or_deferred()
                .expect_err("expected deferred TFO");
            deferred.set_read_grace(Duration::ZERO);

            let read_flag = Arc::new(FlagWaker(AtomicBool::new(false)));
            let read_waker = Waker::from(Arc::clone(&read_flag));
            let mut rcx = Context::from_waker(&read_waker);
            let mut banner = [0_u8; 2];
            let mut rbuf = ReadBuf::new(&mut banner);
            let mut parked = None;
            match Pin::new(deferred.as_mut()).poll_read(&mut rcx, &mut rbuf) {
                Poll::Ready(result) => result.expect("initial banner read"),
                Poll::Pending => {
                    let write_flag = Arc::new(FlagWaker(AtomicBool::new(false)));
                    let write_waker = Waker::from(Arc::clone(&write_flag));
                    let mut wcx = Context::from_waker(&write_waker);
                    let other = if test_shutdown {
                        Pin::new(deferred.as_mut()).poll_shutdown(&mut wcx)
                    } else {
                        Pin::new(deferred.as_mut()).poll_flush(&mut wcx)
                    };
                    match other {
                        Poll::Ready(result) => result.expect("write operation"),
                        Poll::Pending => parked = Some(write_flag),
                    }
                }
            }
            let received = rbuf.filled().len();
            tokio::time::timeout(
                Duration::from_secs(20),
                deferred.read_exact(&mut banner[received..]),
            )
            .await
            .expect("connect did not wake read")
            .expect("read server banner");
            assert_eq!(&banner, b"HI");
            if let Some(flag) = parked {
                assert!(
                    flag.0.load(Ordering::Acquire),
                    "connect did not wake the parked operation (shutdown={test_shutdown})"
                );
            }
            drop(deferred);
            server.await.expect("server join");
        }
    }

    #[cfg(windows)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn windows_deferred_tfo_split_concurrent_read_flush_write_shutdown_no_deadlock() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind listener");
        let target = listener.local_addr().expect("listener addr");
        let server = tokio::spawn(async move {
            let (mut srv, _) = listener.accept().await.expect("accept");
            srv.write_all(b"BANNER").await.expect("write banner");
            let mut got = [0_u8; 4];
            srv.read_exact(&mut got).await.expect("read client msg");
            assert_eq!(&got, b"DONE");
        });

        let net = tfo_platform_network();
        let cancel = CancellationToken::new();
        let mut stream = net
            .connect_tcp_platform_event(
                PlatformNetworkPurpose::FreedomTcp,
                target,
                None,
                Instant::now() + Duration::from_secs(5),
                &cancel,
                false,
            )
            .await
            .expect("prepare split stream");
        if let PlatformTcpStream::DeferredTfo(ref mut d) = stream {
            d.set_read_grace(Duration::ZERO);
        }

        let (mut rd, mut wr) = tokio::io::split(stream);
        let (started, wait) = tokio::sync::oneshot::channel();
        let reader = tokio::spawn(async move {
            let mut banner = [0_u8; 6];
            let mut started = Some(started);
            let read = rd.read_exact(&mut banner);
            tokio::pin!(read);
            std::future::poll_fn(|cx| {
                let result = read.as_mut().poll(cx);
                if let Some(signal) = started.take() {
                    signal.send(()).expect("reader started");
                }
                result
            })
            .await
            .expect("split read banner");
            assert_eq!(&banner, b"BANNER");
        });
        let writer = tokio::spawn(async move {
            wait.await.expect("reader polled");
            wr.flush().await.expect("split flush");
            wr.write_all(b"DONE").await.expect("split write");
            wr.shutdown().await.expect("split shutdown");
        });

        tokio::time::timeout(Duration::from_secs(20), async {
            reader.await.expect("reader join");
            writer.await.expect("writer join");
        })
        .await
        .expect("split concurrent read + flush/write/shutdown must not deadlock");
        server.await.expect("server join");
    }

    #[cfg(windows)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn windows_deferred_tfo_event_entrypoints_preserve_caller_cancellation() {
        let reserved = crate::test_support::ReservedClosedTcpEndpoint::reserve_loopback_ipv4();
        let closed_target = reserved.addr();

        let net = tfo_platform_network();

        // 1. `connect_tcp_platform_event_with_lease_scoped` with multi-token `PlatformCancellationSet`:
        // cancel second token while Pending.
        let tok_a = CancellationToken::new();
        let tok_b = CancellationToken::new();
        let cancel_set = crate::hooks::PlatformCancellationSet::from_tokens([
            tok_a.clone(),
            tok_b.clone(),
        ]);
        let (mut s_pending, _lease1) = net
            .connect_tcp_platform_event_with_lease_scoped(
                PlatformNetworkPurpose::FreedomTcp,
                closed_target,
                None,
                Instant::now() + Duration::from_secs(5),
                &cancel_set,
                None,
                false,
                false,
            )
            .await
            .expect("prepare leased pending stream");
        tok_b.cancel();
        let err_pending = s_pending
            .write_all(b"CANCELLED-EVENT-PENDING")
            .await
            .expect_err("cancelled leased pending stream must fail");
        assert_eq!(err_pending.kind(), std::io::ErrorKind::ConnectionAborted);

        // 2. `connect_tcp_platform_event_with_lease_scoped`: cancel mid-connect via caller token.
        let cancel_leased = CancellationToken::new();
        let (mut s_leased, _lease2) = net
            .connect_tcp_platform_event_with_lease_scoped(
                PlatformNetworkPurpose::FreedomTcp,
                closed_target,
                None,
                Instant::now() + Duration::from_secs(5),
                &cancel_leased,
                None,
                false,
                false,
            )
            .await
            .expect("prepare leased inflight stream");
        assert_cancel_after_admission(&mut s_leased, &cancel_leased).await;

        // 3. `connect_tcp_platform_event`: cancel mid-connect via caller token.
        let cancel_event = CancellationToken::new();
        let mut s_event = net
            .connect_tcp_platform_event(
                PlatformNetworkPurpose::FreedomTcp,
                closed_target,
                None,
                Instant::now() + Duration::from_secs(5),
                &cancel_event,
                false,
            )
            .await
            .expect("prepare event inflight stream");
        assert_cancel_after_admission(&mut s_event, &cancel_event).await;
        drop(reserved);
    }
}
