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
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use socket2::{SockAddr, Socket};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream as TokioTcpStream;
use tokio::sync::watch;
use weneed_reality_server_flight::CancellationToken;

use super::connect_attempt::{is_connect_pending, observe_connect_io_error};
use super::{FailureOrigin, PlatformNetwork, PlatformNetworkError};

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
    pub(super) path_lease: Option<crate::PathLease>,
    pub(super) publish_lease_on_connect: bool,
    pub(super) egress_meta: DeferredEgressMeta,
    pub(super) cancellation: DeferredTfoCancellation,
}

impl PendingTfoSocket {
    fn check_lifetime(&self) -> Result<(), PlatformNetworkError> {
        if self.cancellation.is_cancelled() {
            return Err(PlatformNetworkError::Cancelled);
        }
        if self
            .path_lease
            .as_ref()
            .is_some_and(crate::PathLease::is_cancelled)
        {
            return Err(PlatformNetworkError::NetworkAdmission(
                crate::NetworkAdmissionError::StaleCandidate,
            ));
        }
        if Instant::now() >= self.deadline {
            return Err(PlatformNetworkError::DeadlineExceeded);
        }
        Ok(())
    }
}

struct ConnectOutcome {
    stream: TokioTcpStream,
    bytes_sent: usize,
    used_tfo_syn_data: bool,
    path_lease: Option<crate::PathLease>,
    publish_lease_on_connect: bool,
    egress_meta: DeferredEgressMeta,
}

type DeferredConnectFuture =
    Pin<Box<dyn Future<Output = Result<ConnectOutcome, (PlatformNetworkError, io::Error)>> + Send>>;

struct ConnectingTfoSocket {
    write_initiated: bool,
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
    },
    Failed {
        local_addr: Option<SocketAddr>,
        target: SocketAddr,
    },
}

/// Async TCP stream that defers the OS TCP Fast Open connect syscall (`ConnectEx` on Windows,
/// `connectx` on macOS/iOS, implicit-connect `sendto` on FreeBSD) until the first application
/// write or until the read-grace timer elapses for server-speaks-first protocols.
pub struct DeferredTfoTcpStream {
    state: DeferredTfoState,
    read_grace: Duration,
    read_grace_fut: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
    flush_waker: Option<Waker>,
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
                    .field("write_initiated", &conn.write_initiated)
                    .field("local_addr", &conn.local_addr)
                    .field("target", &conn.target);
            }
            DeferredTfoState::Connected {
                used_tfo_syn_data, ..
            } => {
                s.field("state", &"Connected")
                    .field("used_tfo_syn_data", used_tfo_syn_data);
            }
            DeferredTfoState::Failed { local_addr, target } => {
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
            read_grace: DEFAULT_TFO_READ_GRACE,
            read_grace_fut: None,
            read_waker: None,
            write_waker: None,
            flush_waker: None,
        }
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

    /// Borrows the underlying connected Tokio [`TokioTcpStream`] once established.
    #[must_use]
    pub const fn as_tcp_stream(&self) -> Option<&TokioTcpStream> {
        match &self.state {
            DeferredTfoState::Connected { stream, .. } => Some(stream),
            DeferredTfoState::Pending(_)
            | DeferredTfoState::Connecting(_)
            | DeferredTfoState::Failed { .. } => None,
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

    fn wake_write(&mut self) {
        if let Some(waker) = self.write_waker.take() {
            waker.wake();
        }
        if let Some(waker) = self.flush_waker.take() {
            waker.wake();
        }
    }

    fn wake_other_write(&mut self, cx: &Context<'_>) {
        if let Some(waker) = self.write_waker.take()
            && !waker.will_wake(cx.waker())
        {
            waker.wake();
        }
        if let Some(waker) = self.flush_waker.take()
            && !waker.will_wake(cx.waker())
        {
            waker.wake();
        }
    }

    fn start_connect_from_pending(
        &mut self,
        write_initiated: bool,
        initial_payload: Vec<u8>,
    ) -> Result<(), io::Error> {
        self.read_grace_fut = None;
        let prev = std::mem::replace(
            &mut self.state,
            DeferredTfoState::Failed {
                local_addr: None,
                target: SocketAddr::from(([0, 0, 0, 0], 0)),
            },
        );
        let DeferredTfoState::Pending(pending) = prev else {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        };
        let local_addr = pending
            .socket
            .local_addr()
            .ok()
            .and_then(|sa| sa.as_socket())
            .or(pending.local_addr);
        let target = pending.target;
        let platform = pending.platform.clone();

        if let Err(platform_err) = pending.check_lifetime() {
            let _ = platform
                .inner
                .counters
                .fail(FailureOrigin::FinishTokio, platform_err);
            self.state = DeferredTfoState::Failed { local_addr, target };
            self.wake_read();
            self.wake_write();
            return Err(platform_error_to_io_error(platform_err));
        }

        let cancel_flag = Arc::new(AtomicBool::new(false));
        let cancellation = pending.cancellation.clone();
        let fut: DeferredConnectFuture = Box::pin(execute_tfo_connect(
            *pending,
            initial_payload,
            Arc::clone(&cancel_flag),
        ));
        self.state = DeferredTfoState::Connecting(Box::new(ConnectingTfoSocket {
            write_initiated,
            fut,
            cancel_flag,
            cancellation,
            local_addr,
            target,
            platform,
        }));
        Ok(())
    }

    /// Polls the in-flight connect future when in `Connecting`, finalizing state transitions on
    /// completion. Returns `Poll::Ready(Ok((write_initiated, bytes_sent)))` upon reaching
    /// `Connected`.
    fn poll_connecting(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(bool, usize)>> {
        let DeferredTfoState::Connecting(conn) = &mut self.state else {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        };
        let was_write_initiated = conn.write_initiated;
        let saved_local = conn.local_addr;
        let saved_target = conn.target;

        match conn.fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(outcome)) => {
                let platform = conn.platform.clone();
                if outcome.publish_lease_on_connect
                    && let Some(lease) = &outcome.path_lease
                    && let Err(admit_err) = platform.authority.publish_candidate(lease)
                {
                    let platform_err = PlatformNetworkError::NetworkAdmission(admit_err);
                    let _ = platform
                        .inner
                        .counters
                        .fail(FailureOrigin::FinishTokio, platform_err);
                    self.state = DeferredTfoState::Failed {
                        local_addr: outcome.stream.local_addr().ok().or(saved_local),
                        target: saved_target,
                    };
                    self.wake_read();
                    self.wake_write();
                    return Poll::Ready(Err(platform_error_to_io_error(platform_err)));
                }
                outcome.egress_meta.record_for_stream(&outcome.stream);
                platform
                    .inner
                    .counters
                    .connects_completed
                    .fetch_add(1, Ordering::AcqRel);
                let bytes_sent = outcome.bytes_sent;
                self.state = DeferredTfoState::Connected {
                    stream: outcome.stream,
                    used_tfo_syn_data: outcome.used_tfo_syn_data,
                };
                Poll::Ready(Ok((was_write_initiated, bytes_sent)))
            }
            Poll::Ready(Err((platform_err, io_err))) => {
                let _ = conn
                    .platform
                    .inner
                    .counters
                    .fail(FailureOrigin::FinishTokio, platform_err);
                self.state = DeferredTfoState::Failed {
                    local_addr: saved_local,
                    target: saved_target,
                };
                self.wake_read();
                self.wake_write();
                Poll::Ready(Err(io_err))
            }
        }
    }
}

impl AsyncRead for DeferredTfoTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match &mut this.state {
                DeferredTfoState::Connected { stream, .. } => {
                    return Pin::new(stream).poll_read(cx, buf);
                }
                DeferredTfoState::Failed { .. } => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
                }
                DeferredTfoState::Connecting(conn) if conn.write_initiated => {
                    // Never poll a write-initiated connect future from `poll_read`; otherwise
                    // `bytes_sent` credit would be lost and cause duplicate data on write.
                    this.read_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                DeferredTfoState::Connecting(_) => {
                    return match this.poll_connecting(cx) {
                        Poll::Pending => {
                            this.read_waker = Some(cx.waker().clone());
                            Poll::Pending
                        }
                        Poll::Ready(Ok(_)) => {
                            this.read_waker = None;
                            this.wake_write();
                            continue;
                        }
                        Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                    };
                }
                DeferredTfoState::Pending(pending) => {
                    if let Err(platform_err) = pending.check_lifetime() {
                        let local_addr = pending.local_addr;
                        let target = pending.target;
                        let _ = pending
                            .platform
                            .inner
                            .counters
                            .fail(FailureOrigin::FinishTokio, platform_err);
                        this.read_grace_fut = None;
                        this.state = DeferredTfoState::Failed { local_addr, target };
                        this.wake_write();
                        return Poll::Ready(Err(platform_error_to_io_error(platform_err)));
                    }

                    if !this.read_grace.is_zero() {
                        if this.read_grace_fut.is_none() {
                            let grace = this.read_grace;
                            let deadline = pending.deadline;
                            let cancellation = pending.cancellation.clone();
                            let path_lease = pending.path_lease.clone();
                            let sleep_dur =
                                deadline.saturating_duration_since(Instant::now()).min(grace);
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

                    if let Err(err) = this.start_connect_from_pending(false, Vec::new()) {
                        return Poll::Ready(Err(err));
                    }
                }
            }
        }
    }
}

impl AsyncWrite for DeferredTfoTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            match &mut self.state {
                DeferredTfoState::Connected { stream, .. } => {
                    return Pin::new(stream).poll_write(cx, buf);
                }
                DeferredTfoState::Failed { .. } => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
                }
                DeferredTfoState::Pending(_) => {
                    if buf.is_empty() {
                        return Poll::Ready(Ok(0));
                    }
                    let take_len = buf.len().min(MAX_TFO_INITIAL_PAYLOAD);
                    let initial_payload = buf.get(..take_len).unwrap_or(buf).to_vec();
                    if let Err(err) = self.start_connect_from_pending(true, initial_payload) {
                        return Poll::Ready(Err(err));
                    }
                }
                DeferredTfoState::Connecting(conn) => {
                    if conn.write_initiated && buf.is_empty() {
                        // Do not poll `conn.fut` for an empty write while a non-empty write-initiated
                        // connect is in flight; otherwise `bytes_sent` credit would be dropped.
                        return Poll::Ready(Ok(0));
                    }
                    return match self.poll_connecting(cx) {
                        Poll::Pending => {
                            self.write_waker = Some(cx.waker().clone());
                            Poll::Pending
                        }
                        Poll::Ready(Ok((write_initiated, bytes_sent))) => {
                            self.wake_other_write(cx);
                            self.wake_read();
                            if write_initiated && bytes_sent > 0 {
                                return Poll::Ready(Ok(bytes_sent.min(buf.len())));
                            }
                            continue;
                        }
                        Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                    };
                }
            }
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if let DeferredTfoState::Connected { stream, .. } = &mut self.state {
            return Pin::new(stream).poll_write_vectored(cx, bufs);
        }
        let Some(first) = bufs.iter().find(|slice| !slice.is_empty()) else {
            return Poll::Ready(Ok(0));
        };
        self.poll_write(cx, first)
    }

    fn is_write_vectored(&self) -> bool {
        match &self.state {
            DeferredTfoState::Connected { stream, .. } => stream.is_write_vectored(),
            DeferredTfoState::Pending(_)
            | DeferredTfoState::Connecting(_)
            | DeferredTfoState::Failed { .. } => false,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match &mut self.state {
                DeferredTfoState::Pending(_) => return Poll::Ready(Ok(())),
                DeferredTfoState::Connected { stream, .. } => {
                    return Pin::new(stream).poll_flush(cx);
                }
                DeferredTfoState::Failed { .. } => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
                }
                DeferredTfoState::Connecting(conn) if conn.write_initiated => {
                    // Never steal `poll_connecting` from a write-initiated connect in `poll_flush`,
                    // which would discard `bytes_sent` credit and cause duplicate writes on retry.
                    self.flush_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                DeferredTfoState::Connecting(_) => match self.poll_connecting(cx) {
                    Poll::Pending => {
                        self.write_waker = Some(cx.waker().clone());
                        return Poll::Pending;
                    }
                    Poll::Ready(Ok(_)) => {
                        self.wake_other_write(cx);
                        self.wake_read();
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                },
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match &mut self.state {
                DeferredTfoState::Pending(pending) => {
                    let local_addr = pending.local_addr;
                    let target = pending.target;
                    pending.cancellation.cancel_external();
                    self.read_grace_fut = None;
                    self.state = DeferredTfoState::Failed { local_addr, target };
                    self.wake_read();
                    self.wake_write();
                    return Poll::Ready(Ok(()));
                }
                DeferredTfoState::Connected { stream, .. } => {
                    return Pin::new(stream).poll_shutdown(cx);
                }
                DeferredTfoState::Failed { .. } => return Poll::Ready(Ok(())),
                DeferredTfoState::Connecting(_) => match self.poll_connecting(cx) {
                    Poll::Pending => {
                        self.write_waker = Some(cx.waker().clone());
                        return Poll::Pending;
                    }
                    Poll::Ready(Ok(_)) => {
                        self.wake_other_write(cx);
                        self.wake_read();
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                },
            }
        }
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

    /// Borrows the underlying connected Tokio [`TokioTcpStream`] if already established.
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
        if path_lease.is_some_and(crate::PathLease::is_cancelled) {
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
    path_lease: Option<&crate::PathLease>,
) -> Result<TokioTcpStream, (PlatformNetworkError, io::Error)> {
    if let Err(err) = socket.set_nonblocking(true) {
        let pe = PlatformNetworkError::Finalize {
            kind: super::PlatformIoErrorKind::from_io_error(&err),
        };
        return Err((pe, err));
    }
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
        wait_for_async_tcp_connect(&stream, deadline, cancellation, path_lease).await?;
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
    if path_lease.is_some_and(crate::PathLease::is_cancelled) {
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
            || path_lease.is_some_and(crate::PathLease::is_cancelled)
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
    payload: Vec<u8>,
    cancel_flag: Arc<AtomicBool>,
) -> Result<ConnectOutcome, (PlatformNetworkError, io::Error)> {
    let PendingTfoSocket {
        platform,
        socket,
        target,
        local_addr: _,
        deadline,
        tcp_no_delay,
        path_lease,
        publish_lease_on_connect,
        egress_meta,
        cancellation,
    } = pending;

    let payload_non_empty = !payload.is_empty();
    let cancel_for_blocking = cancellation.clone();
    let lease_for_blocking = path_lease.clone();
    let flag_for_blocking = Arc::clone(&cancel_flag);
    let step = tokio::task::spawn_blocking(move || {
        run_windows_connect_ex_blocking(
            socket,
            target,
            &payload,
            deadline,
            &flag_for_blocking,
            &cancel_for_blocking,
            lease_for_blocking.as_ref(),
        )
    })
    .await
    .map_err(|join_err| {
        (
            PlatformNetworkError::Cancelled,
            io::Error::new(io::ErrorKind::ConnectionAborted, join_err),
        )
    })?;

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
                path_lease,
                publish_lease_on_connect,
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
                path_lease.as_ref(),
            )
            .await?;
            Ok(ConnectOutcome {
                stream,
                bytes_sent: 0,
                used_tfo_syn_data: false,
                path_lease,
                publish_lease_on_connect,
                egress_meta,
            })
        }
        WindowsConnectExStep::Failed(err) => Err(map_windows_connect_ex_error(
            err,
            deadline,
            &cancellation,
            &cancel_flag,
            path_lease.as_ref(),
        )),
    }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
async fn execute_darwin_tfo_connect(
    pending: PendingTfoSocket,
    payload: Vec<u8>,
) -> Result<ConnectOutcome, (PlatformNetworkError, io::Error)> {
    let PendingTfoSocket {
        platform,
        socket,
        target,
        local_addr: _,
        deadline,
        tcp_no_delay,
        path_lease,
        publish_lease_on_connect,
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
                wait_for_async_tcp_connect(&stream, deadline, &cancellation, path_lease.as_ref())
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
                path_lease,
                publish_lease_on_connect,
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
                path_lease.as_ref(),
            )
            .await?;
            Ok(ConnectOutcome {
                stream,
                bytes_sent: 0,
                used_tfo_syn_data: false,
                path_lease,
                publish_lease_on_connect,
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
    payload: Vec<u8>,
) -> Result<ConnectOutcome, (PlatformNetworkError, io::Error)> {
    let PendingTfoSocket {
        platform,
        socket,
        target,
        local_addr: _,
        deadline,
        tcp_no_delay,
        path_lease,
        publish_lease_on_connect,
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
                wait_for_async_tcp_connect(&stream, deadline, &cancellation, path_lease.as_ref())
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
                path_lease,
                publish_lease_on_connect,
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
                path_lease.as_ref(),
            )
            .await?;
            Ok(ConnectOutcome {
                stream,
                bytes_sent: 0,
                used_tfo_syn_data: false,
                path_lease,
                publish_lease_on_connect,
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
    payload: Vec<u8>,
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
            path_lease,
            publish_lease_on_connect,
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
            path_lease.as_ref(),
        )
        .await?;
        Ok(ConnectOutcome {
            stream,
            bytes_sent: 0,
            used_tfo_syn_data: false,
            path_lease,
            publish_lease_on_connect,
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
        assert!(wrapped.used_tfo_syn_data(), "expected used_tfo_syn_data == true");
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
        let trigger_grace = cancel_grace.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            trigger_grace.cancel();
        });
        let grace_started = Instant::now();
        let mut buf = [0_u8; 8];
        let err2 = s2
            .read(&mut buf)
            .await
            .expect_err("cancelled grace stream must fail on read");
        assert_eq!(err2.kind(), std::io::ErrorKind::ConnectionAborted);
        assert!(
            grace_started.elapsed() < Duration::from_secs(3),
            "cancel during read grace should wake immediately, took {:?}",
            grace_started.elapsed()
        );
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
        let trigger_inflight = cancel_inflight.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(35)).await;
            trigger_inflight.cancel();
        });
        let inflight_started = Instant::now();
        let err3 = s3
            .write_all(b"CANCEL-MID-CONNECT")
            .await
            .expect_err("mid-connect cancelled stream must fail");
        assert_eq!(err3.kind(), std::io::ErrorKind::ConnectionAborted);
        assert!(
            inflight_started.elapsed() < Duration::from_secs(3),
            "mid-connect CancelIoEx took too long: {:?}",
            inflight_started.elapsed()
        );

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
        let timed_out = tokio::time::timeout(
            Duration::from_millis(30),
            s4.write_all(b"DROP-WHILE-CONNECTING"),
        )
        .await;
        assert!(timed_out.is_err(), "expected write to still be pending before drop");
        drop(s4);
        tokio::time::sleep(Duration::from_millis(60)).await;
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
        assert!(stream.used_tfo_syn_data());
        let mut reply = [0_u8; 2];
        stream.read_exact(&mut reply).await.expect("read");
        assert_eq!(&reply, b"OK");
        server.await.expect("server join");
        let report = net.report();
        assert_eq!(report.sockets_created(), 1);
        assert_eq!(report.policy_calls(), 1);
        assert_eq!(report.failures(), 0);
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

        let write_waker_flag = Arc::new(FlagWaker(AtomicBool::new(false)));
        let write_waker = Waker::from(Arc::clone(&write_waker_flag));
        let mut wcx = Context::from_waker(&write_waker);

        // First poll starts `Connecting { write_initiated: true }` on spawn_blocking -> Pending.
        let first = Pin::new(deferred.as_mut()).poll_write(&mut wcx, payload);
        if first.is_pending() {
            // While `Connecting { write_initiated: true }`, `poll_flush` MUST stay Pending and
            // NOT steal `poll_connecting`, and empty `poll_write(&[])` MUST return Ok(0) without
            // stealing `bytes_sent`.
            let flush_waker_flag = Arc::new(FlagWaker(AtomicBool::new(false)));
            let flush_waker = Waker::from(Arc::clone(&flush_waker_flag));
            let mut fcx = Context::from_waker(&flush_waker);
            assert!(
                Pin::new(deferred.as_mut()).poll_flush(&mut fcx).is_pending(),
                "poll_flush must not steal write-initiated connect"
            );
            let empty_res = Pin::new(deferred.as_mut()).poll_write(&mut wcx, &[]);
            assert!(
                matches!(empty_res, Poll::Ready(Ok(0))),
                "empty poll_write must return Ready(Ok(0)) without stealing write-initiated connect"
            );
            assert!(
                !deferred.is_connected(),
                "neither poll_flush nor empty poll_write may consume write-initiated connect"
            );

            // Now complete the pending `poll_write(payload)` cleanly.
            let written = std::future::poll_fn(|cx| {
                Pin::new(deferred.as_mut()).poll_write(cx, payload)
            })
            .await
            .expect("complete deferred write");
            assert_eq!(written, payload.len());
            assert!(
                flush_waker_flag.0.load(Ordering::Acquire),
                "parked flush waker should be woken when write-initiated connect completes"
            );
        } else {
            assert!(matches!(first, Poll::Ready(Ok(n)) if n == payload.len()));
        }

        assert!(deferred.used_tfo_syn_data());
        deferred.flush().await.expect("flush");
        deferred.shutdown().await.expect("shutdown");
        server.await.expect("server join");
    }

    #[cfg(windows)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn windows_deferred_tfo_read_connect_wakes_parked_flush_and_shutdown_and_split() {
        // Part A: deterministic waker-overwrite verification for `poll_flush` and `poll_shutdown`
        // when `poll_read` initiates connect (`write_initiated == false`).
        for test_shutdown in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind listener");
            let target = listener.local_addr().expect("listener addr");
            let server = tokio::spawn(async move {
                let (mut srv, _) = listener.accept().await.expect("accept");
                let _ = srv.write_all(b"HI").await;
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
            let mut rbuf_storage = [0_u8; 8];
            let mut rbuf = ReadBuf::new(&mut rbuf_storage);
            let r0 = Pin::new(deferred.as_mut()).poll_read(&mut rcx, &mut rbuf);
            if r0.is_pending() {
                let write_flag = Arc::new(FlagWaker(AtomicBool::new(false)));
                let write_waker = Waker::from(Arc::clone(&write_flag));
                let mut wcx = Context::from_waker(&write_waker);
                let w0 = if test_shutdown {
                    Pin::new(deferred.as_mut()).poll_shutdown(&mut wcx)
                } else {
                    Pin::new(deferred.as_mut()).poll_flush(&mut wcx)
                };
                if w0.is_pending() {
                    // Drive completion strictly via `poll_read` (overwriting `conn.fut`'s waker).
                    let deadline = Instant::now() + Duration::from_secs(2);
                    while !deferred.is_connected() {
                        assert!(Instant::now() < deadline, "connect did not finish");
                        let mut b = [0_u8; 8];
                        let mut rb = ReadBuf::new(&mut b);
                        let _ = Pin::new(deferred.as_mut()).poll_read(&mut rcx, &mut rb);
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    assert!(
                        write_flag.0.load(Ordering::Acquire),
                        "write_waker must be woken when poll_read completes connect (shutdown={test_shutdown})"
                    );
                }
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
            d.set_read_grace(Duration::from_millis(10));
        }

        let (mut rd, mut wr) = tokio::io::split(stream);
        let reader = tokio::spawn(async move {
            let mut banner = [0_u8; 6];
            rd.read_exact(&mut banner).await.expect("split read banner");
            assert_eq!(&banner, b"BANNER");
        });
        let writer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            wr.flush().await.expect("split flush");
            wr.write_all(b"DONE").await.expect("split write");
            wr.shutdown().await.expect("split shutdown");
        });

        tokio::time::timeout(Duration::from_secs(3), async {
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
        let trigger_leased = cancel_leased.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(35)).await;
            trigger_leased.cancel();
        });
        let started_leased = Instant::now();
        let err_leased = s_leased
            .write_all(b"CANCELLED-EVENT-LEASED-INFLIGHT")
            .await
            .expect_err("mid-connect cancelled leased event stream must fail");
        assert_eq!(err_leased.kind(), std::io::ErrorKind::ConnectionAborted);
        assert!(
            started_leased.elapsed() < Duration::from_secs(3),
            "leased event mid-connect cancel took too long: {:?}",
            started_leased.elapsed()
        );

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
        let trigger_event = cancel_event.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(35)).await;
            trigger_event.cancel();
        });
        let started_event = Instant::now();
        let err_event = s_event
            .write_all(b"CANCELLED-EVENT-INFLIGHT")
            .await
            .expect_err("mid-connect cancelled event stream must fail");
        assert_eq!(err_event.kind(), std::io::ErrorKind::ConnectionAborted);
        assert!(
            started_event.elapsed() < Duration::from_secs(3),
            "event mid-connect cancel took too long: {:?}",
            started_event.elapsed()
        );
        drop(reserved);
    }
}
