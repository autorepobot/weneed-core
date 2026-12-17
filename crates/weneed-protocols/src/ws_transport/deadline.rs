// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;
use weneed_reality_server_flight::CancellationToken;

/// The first authenticated end decides which endpoint initiates Close.
/// A simultaneous end on both sides makes both active, never both passive.
#[derive(Default, Clone, Copy, Eq, PartialEq)]
pub(super) enum ApplicationEnd {
    #[default]
    Open,
    LocalOnly,
    PeerOnly,
    LocalThenPeer,
    PeerThenLocal,
}

#[derive(Default)]
struct State {
    read: Option<Instant>,
    write: Option<Instant>,
    close: Option<Instant>,
    reader: Option<Waker>,
    stopped: bool,
    upload_stop: Option<CancellationToken>,
    application: ApplicationEnd,
    writer: Option<Waker>,
    handshake: Option<Waker>,
    maintenance: Option<Waker>,
    close_waiter: Option<Waker>,
}

/// Independently changeable read/write budgets, including already pending I/O.
#[derive(Clone, Default)]
pub struct WsDeadlineHandle(Arc<Mutex<State>>);

impl std::fmt::Debug for WsDeadlineHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        formatter
            .debug_struct("WsDeadlineHandle")
            .field("read", &state.read)
            .field("write", &state.write)
            .finish()
    }
}

impl WsDeadlineHandle {
    pub(crate) fn received_terminal(&self) {
        let mut state = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        state.application = match state.application {
            ApplicationEnd::Open => ApplicationEnd::PeerOnly,
            ApplicationEnd::LocalOnly => ApplicationEnd::LocalThenPeer,
            previous => previous,
        };
    }

    pub(crate) fn sending_terminal(&self) {
        let mut state = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        state.application = match state.application {
            ApplicationEnd::Open => ApplicationEnd::LocalOnly,
            ApplicationEnd::PeerOnly => ApplicationEnd::PeerThenLocal,
            previous => previous,
        };
    }

    pub(super) fn application_end(&self) -> ApplicationEnd {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).application
    }

    pub(super) fn upload_stop(&self) -> CancellationToken {
        let mut state = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.stopped {
            let stop = CancellationToken::new();
            stop.cancel();
            return stop;
        }
        state.upload_stop.get_or_insert_with(CancellationToken::new).clone()
    }

    pub(super) fn stop_upload(&self) {
        let stop = {
            let mut state = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            state.stopped = true;
            state.upload_stop.take()
        };
        if let Some(stop) = stop {
            stop.cancel();
        }
    }

    pub(super) fn begin_close(&self, timeout: Duration) -> Instant {
        let proposed = Instant::now() + timeout;
        let deadline = {
            let mut state = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let deadline = state.close.map_or(proposed, |old| old.min(proposed));
            state.close = Some(deadline);
            deadline
        };
        self.wake_waiters();
        deadline
    }

    pub(super) fn close_deadline(&self) -> Option<Instant> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .close
    }

    pub fn set_read_deadline(&self, deadline: Option<Instant>) {
        let waiters = {
            let mut state = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.read = deadline;
            [
                state.reader.take(),
                state.writer.take(),
                state.handshake.take(),
                state.maintenance.take(),
                state.close_waiter.take(),
            ]
        };
        wake(waiters);
    }

    pub fn set_write_deadline(&self, deadline: Option<Instant>) {
        let waiters = {
            let mut state = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.write = deadline;
            [
                state.reader.take(),
                state.writer.take(),
                state.handshake.take(),
                state.maintenance.take(),
                state.close_waiter.take(),
            ]
        };
        wake(waiters);
    }

    #[must_use]
    pub fn read_deadline(&self) -> Option<Instant> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .read
    }

    #[must_use]
    pub fn write_deadline(&self) -> Option<Instant> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .write
    }

    pub(super) fn register(&self, writing: bool, cx: &Context<'_>) -> Option<Instant> {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let deadline = if writing { state.write } else { state.read };
        let slot = if writing {
            &mut state.writer
        } else {
            &mut state.reader
        };
        if !slot.as_ref().is_some_and(|old| old.will_wake(cx.waker())) {
            *slot = Some(cx.waker().clone());
        }
        deadline
    }

    pub(super) fn wake_waiters(&self) {
        let waiters = {
            let mut state = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            [
                state.reader.take(),
                state.writer.take(),
                state.handshake.take(),
                state.maintenance.take(),
                state.close_waiter.take(),
            ]
        };
        wake(waiters);
    }

    /// Internal I/O can be polled by either half; wake both current callers.
    /// The weak link avoids a Waker -> deadline state -> Waker ownership cycle.
    pub(super) fn io_waker(&self) -> Waker {
        Waker::from(Arc::new(IoWake(Arc::downgrade(&self.0))))
    }

    fn register_handshake(&self, writing: bool, cx: &Context<'_>) -> Option<Instant> {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !state
            .handshake
            .as_ref()
            .is_some_and(|old| old.will_wake(cx.waker()))
        {
            state.handshake = Some(cx.waker().clone());
        }
        if writing { state.write } else { state.read }
    }

    pub(super) fn register_maintenance(&self, cx: &Context<'_>) {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !state
            .maintenance
            .as_ref()
            .is_some_and(|old| old.will_wake(cx.waker()))
        {
            state.maintenance = Some(cx.waker().clone());
        }
    }

    /// Observe the first D and install its waiter under the same lock, so
    /// beginning Close cannot race a budget that was polled before D existed.
    pub(super) fn register_close(&self, cx: &Context<'_>) -> Option<Instant> {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !state
            .close_waiter
            .as_ref()
            .is_some_and(|old| old.will_wake(cx.waker()))
        {
            state.close_waiter = Some(cx.waker().clone());
        }
        state.close
    }
}

struct IoWake(Weak<Mutex<State>>);

impl Wake for IoWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        if let Some(state) = self.0.upgrade() {
            let waiters = {
                let mut state = state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                [
                    state.reader.take(),
                    state.writer.take(),
                    state.handshake.take(),
                    state.maintenance.take(),
                    state.close_waiter.take(),
                ]
            };
            wake(waiters);
        }
    }
}

fn wake(waiters: [Option<Waker>; 5]) {
    for waker in waiters.into_iter().flatten() {
        waker.wake();
    }
}

#[derive(Default)]
pub(super) struct DeadlineTimer {
    target: Option<Instant>,
    sleep: Option<Pin<Box<Sleep>>>,
}

impl DeadlineTimer {
    pub(super) fn poll(&mut self, deadline: Option<Instant>, cx: &mut Context<'_>) -> bool {
        if deadline != self.target {
            self.target = deadline;
            self.sleep = deadline.map(|at| Box::pin(tokio::time::sleep_until(at.into())));
        }
        if deadline.is_some_and(|at| at <= Instant::now()) {
            return true;
        }
        self.sleep
            .as_mut()
            .is_some_and(|sleep| sleep.as_mut().poll(cx).is_ready())
    }
}

pub(super) struct HandshakeIo<IO> {
    pub(super) io: IO,
    pub(super) deadlines: WsDeadlineHandle,
    read_timer: DeadlineTimer,
    write_timer: DeadlineTimer,
}

impl<IO> HandshakeIo<IO> {
    pub(super) fn new(io: IO, deadlines: WsDeadlineHandle) -> Self {
        Self {
            io,
            deadlines,
            read_timer: DeadlineTimer::default(),
            write_timer: DeadlineTimer::default(),
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for HandshakeIo<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let deadline = this.deadlines.register_handshake(false, cx);
        if this.read_timer.poll(deadline, cx) {
            // A local budget pauses this physical direction without dropping
            // the connection-owned Upgrade future and its HTTP parser state.
            return Poll::Pending;
        }
        Pin::new(&mut this.io).poll_read(cx, output)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for HandshakeIo<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_expired(cx) {
            return Poll::Pending;
        }
        Pin::new(&mut this.io).poll_write(cx, input)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_expired(cx) {
            return Poll::Pending;
        }
        Pin::new(&mut this.io).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_expired(cx) {
            return Poll::Pending;
        }
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

impl<IO> HandshakeIo<IO> {
    fn write_expired(&mut self, cx: &mut Context<'_>) -> bool {
        let deadline = self.deadlines.register_handshake(true, cx);
        self.write_timer.poll(deadline, cx)
    }
}
