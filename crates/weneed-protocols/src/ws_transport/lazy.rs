// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use weneed_reality_server_flight::CancellationToken;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::deadline::DeadlineTimer;
use super::frame::{extend_prefix, prefix_len};
use super::handshake::upgrade_with_handle;
use super::{
    StoredError, WsClosureSnapshot, WsDeadlineHandle, WsOptions, WsRetirementJoin, WsRole, WsStream,
};

type Upgrade<IO> = Pin<Box<dyn Future<Output = io::Result<WsStream<IO>>> + Send>>;

enum State<IO> {
    New(Box<(IO, WsOptions)>),
    Upgrading(Upgrade<IO>),
    Open(Box<WsStream<IO>>),
    Failed(StoredError),
    Closed,
}

/// One-shot lazy client Upgrade, including ownership of an accepted early write.
///
/// Empty writes and flushes do not establish a new connection. The first read
/// establishes it without early data. A complete first write fitting the bound
/// is accepted into the one Upgrade future and is never replayed after failure.
pub struct WsClientIo<IO> {
    state: State<IO>,
    outer_max_plaintext: Option<usize>,
    absolute_deadline: Instant,
    cancellation: CancellationToken,
    deadlines: WsDeadlineHandle,
    scheduler: Waker,
    read_timer: DeadlineTimer,
    write_timer: DeadlineTimer,
    carrier_observer: Option<fn(&IO) -> Option<super::TlsClosureSnapshot>>,
    protocol_carrier_close: Option<super::WsProtocolClose<IO>>,
    closure: WsClosureSnapshot,
}

impl<IO> std::fmt::Debug for WsClientIo<IO> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = match &self.state {
            State::New(..) => "new",
            State::Upgrading(_) => "upgrading",
            State::Open(_) => "open",
            State::Failed(_) => "failed",
            State::Closed => "closed",
        };
        formatter
            .debug_struct("WsClientIo")
            .field("state", &state)
            .field("deadlines", &self.deadlines)
            .finish_non_exhaustive()
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin + Send + 'static> WsClientIo<IO> {
    #[must_use]
    pub fn new(
        io: IO,
        options: WsOptions,
        absolute_deadline: Instant,
        cancellation: CancellationToken,
    ) -> Self {
        let validation = options.validate(WsRole::Client).and_then(|()| {
            if options.early_data.is_empty() {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "lazy WS owns first-write early data; options.early_data must be empty",
                ))
            }
        });
        let mut closure = WsClosureSnapshot::default();
        let state = match validation {
            Ok(()) => State::New(Box::new((io, options))),
            Err(error) => {
                observe_failure(&mut closure, &error);
                State::Failed(StoredError::new(error))
            }
        };
        let deadlines = WsDeadlineHandle::default();
        let scheduler = deadlines.io_waker();
        Self {
            state,
            outer_max_plaintext: None,
            absolute_deadline,
            cancellation,
            deadlines,
            scheduler,
            read_timer: DeadlineTimer::default(),
            write_timer: DeadlineTimer::default(),
            carrier_observer: None,
            protocol_carrier_close: None,
            closure,
        }
    }

    #[must_use]
    pub fn with_max_plaintext(mut self, outer_max_plaintext: Option<usize>) -> Self {
        self.outer_max_plaintext = outer_max_plaintext;
        if let State::Open(stream) = &mut self.state {
            stream.max_data_frame =
                super::max_ws_data_frame_for_record(WsRole::Client, outer_max_plaintext);
        }
        self
    }

    #[must_use]
    pub fn preferred_write_chunk(&self) -> Option<usize> {
        if let State::Open(stream) = &self.state {
            stream.preferred_write_chunk()
        } else {
            let frame =
                super::max_ws_data_frame_for_record(WsRole::Client, self.outer_max_plaintext);
            (frame < super::MAX_DATA_FRAME).then_some(frame)
        }
    }

    #[must_use]
    pub fn deadline_handle(&self) -> WsDeadlineHandle {
        self.deadlines.clone()
    }

    #[must_use]
    pub const fn supports_half_close(&self) -> bool {
        false
    }

    /// A received Close permanently ends admission of new WebSocket data.
    pub(super) fn peer_close_received(&self) -> bool {
        matches!(&self.state, State::Open(stream) if stream.close_flags.received)
    }

    #[must_use]
    pub fn closure_snapshot(&self) -> Option<WsClosureSnapshot> {
        match &self.state {
            State::Open(stream) => Some(stream.closure_snapshot()),
            State::Failed(_) | State::Closed if self.closure.first_failure.is_some() => {
                Some(self.closure.clone())
            }
            _ => None,
        }
    }

    /// Optional metadata-only observation of the single underlying carrier.
    #[must_use]
    pub fn with_carrier_observer(
        mut self,
        observer: fn(&IO) -> Option<super::TlsClosureSnapshot>,
    ) -> Self {
        self.carrier_observer = Some(observer);
        if let State::Open(stream) = &mut self.state {
            stream.carrier_observer = Some(observer);
        }
        self
    }

    fn opened(&self, mut stream: WsStream<IO>) -> State<IO> {
        stream.carrier_observer = self.carrier_observer;
        stream.max_data_frame =
            super::max_ws_data_frame_for_record(WsRole::Client, self.outer_max_plaintext);
        if let Some(close) = self.protocol_carrier_close {
            stream = stream.with_wss_protocol_close(close);
        }
        State::Open(Box::new(stream))
    }

    /// Explicit factory choice for ordinary TLS, not inferred from metadata.
    #[must_use]
    pub fn with_wss_protocol_close(mut self, close: super::WsProtocolClose<IO>) -> Self {
        self.protocol_carrier_close = Some(close);
        if let State::Open(stream) = &mut self.state {
            stream.protocol_carrier_close = Some(close);
        }
        self
    }

    fn failed(&mut self, error: io::Error) -> State<IO> {
        observe_failure(&mut self.closure, &error);
        State::Failed(StoredError::new(error))
    }

    fn preserve_unopened_carrier(&mut self) {
        if let State::New(new_state) = &self.state
            && let Some(observer) = self.carrier_observer
        {
            self.closure.tls = observer(&new_state.0);
        }
    }

    pub(super) fn close_budget(&self) -> Option<super::WsCloseBudget> {
        match &self.state {
            State::Open(stream) => Some(super::WsCloseBudget::from_stream(stream)),
            _ => None,
        }
    }

    fn retire_upgrade(&mut self) {
        match &self.state {
            State::New(..) => {
                self.preserve_unopened_carrier();
                if self.cancellation.is_cancelled() {
                    self.state = self.failed(super::cancelled_error());
                } else {
                    self.state = State::Closed;
                }
            }
            State::Upgrading(_) => {
                if let Err(error) = self.check_establishment_budget() {
                    if let State::Failed(failure) = &self.state {
                        failure.restore(error);
                    }
                } else {
                    self.state = self.failed(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "WebSocket upgrade interrupted before it completed",
                    ));
                }
            }
            State::Open(_) | State::Closed | State::Failed(_) => return,
        }
        self.deadlines.wake_waiters();
    }

    pub(super) fn poll_join_retirement(&mut self, cx: &mut Context<'_>) -> Poll<WsRetirementJoin> {
        if let State::Open(stream) = &mut self.state {
            return stream.poll_join_retirement(cx);
        }
        self.retire_upgrade();
        Poll::Ready(WsRetirementJoin {
            snapshot: self.closure.clone(),
            error: None,
            origin: match &self.state {
                State::Closed => super::WsRetirementOrigin::Unused,
                State::Failed(error) => super::WsRetirementOrigin::UpgradeFailed(error.error()),
                _ => super::WsRetirementOrigin::Established,
            },
        })
    }

    /// Maintenance may advance an existing Upgrade, but never establishes a
    /// New lazy connection or turns a terminal into a session-select result.
    pub(super) fn maintain(&mut self, cx: &mut Context<'_>) {
        self.deadlines.register_maintenance(cx);
        if matches!(
            self.state,
            State::New(..) | State::Closed | State::Failed(_)
        ) {
            return;
        }
        if let Err(error) = self.check_establishment_budget() {
            if let State::Failed(failure) = &self.state {
                failure.restore(error);
            }
            return;
        }
        if let State::Upgrading(future) = &mut self.state {
            let mut io_context = Context::from_waker(&self.scheduler);
            match future.as_mut().poll(&mut io_context) {
                Poll::Pending => return,
                Poll::Ready(Ok(stream)) => self.state = self.opened(stream),
                Poll::Ready(Err(error)) => self.state = self.failed(error),
            }
            self.deadlines.wake_waiters();
        }
        if let State::Open(stream) = &mut self.state {
            stream.maintain(cx);
        }
    }

    fn start(&mut self, early: Vec<u8>) -> io::Result<()> {
        self.check_establishment_budget()?;
        let State::New(new_state) = std::mem::replace(&mut self.state, State::Closed) else {
            return Err(io::Error::other("lazy WS upgrade started in invalid state"));
        };
        let (io, mut options) = *new_state;
        options.early_data = early;
        self.state = State::Upgrading(Box::pin(upgrade_with_handle(
            io,
            options,
            self.absolute_deadline,
            self.cancellation.clone(),
            self.deadlines.clone(),
            WsRole::Client,
        )));
        self.deadlines.wake_waiters();
        Ok(())
    }

    fn check_establishment_budget(&mut self) -> io::Result<()> {
        if !matches!(self.state, State::New(..) | State::Upgrading(_)) {
            return Ok(());
        }
        let error = if self.cancellation.is_cancelled() {
            Some(super::cancelled_error())
        } else if self.absolute_deadline <= Instant::now() {
            Some(io::Error::new(
                io::ErrorKind::TimedOut,
                "lazy WS absolute Upgrade deadline expired",
            ))
        } else {
            None
        };
        if let Some(error) = error {
            self.preserve_unopened_carrier();
            observe_failure(&mut self.closure, &error);
            let failure = StoredError::new(error);
            let error = failure.error();
            self.state = State::Failed(failure);
            self.deadlines.wake_waiters();
            return Err(error);
        }
        Ok(())
    }

    fn local_deadline_expired(&mut self, writing: bool) -> bool {
        let mut io_context = Context::from_waker(&self.scheduler);
        if writing {
            self.write_timer
                .poll(self.deadlines.write_deadline(), &mut io_context)
        } else {
            self.read_timer
                .poll(self.deadlines.read_deadline(), &mut io_context)
        }
    }

    fn poll_open(&mut self, writing: bool) -> Poll<io::Result<&mut WsStream<IO>>> {
        if let Err(error) = self.check_establishment_budget() {
            return Poll::Ready(Err(error));
        }
        if matches!(self.state, State::New(..) | State::Upgrading(_))
            && self.local_deadline_expired(writing)
        {
            let error = local_timeout(writing);
            observe_failure(&mut self.closure, &error);
            return Poll::Ready(Err(error));
        }
        if matches!(self.state, State::New(..))
            && let Err(error) = self.start(Vec::new())
        {
            return Poll::Ready(Err(error));
        }
        if let State::Upgrading(future) = &mut self.state {
            let mut io_context = Context::from_waker(&self.scheduler);
            match future.as_mut().poll(&mut io_context) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(stream)) => self.state = self.opened(stream),
                Poll::Ready(Err(error)) => self.state = self.failed(error),
            }
            self.deadlines.wake_waiters();
        }
        match &mut self.state {
            State::Open(stream) => Poll::Ready(Ok(stream)),
            State::Failed(error) => Poll::Ready(Err(error.error())),
            State::Closed => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "lazy WS connection is closed",
            ))),
            State::New(..) | State::Upgrading(_) => Poll::Pending,
        }
    }
}

fn observe_failure(snapshot: &mut WsClosureSnapshot, error: &io::Error) {
    let source = super::WsRetirementError::from_io(error);
    let operation = if source.source == super::WsRetirementErrorSource::Cancelled {
        super::WsFailureOperation::Cancelled
    } else if error.kind() == io::ErrorKind::TimedOut {
        super::WsFailureOperation::Deadline
    } else {
        super::WsFailureOperation::Upgrade
    };
    snapshot
        .first_failure
        .get_or_insert_with(|| super::WsClosureFailure {
            at: Instant::now(),
            operation,
            error: source,
        });
}

impl<IO: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncRead for WsClientIo<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        this.deadlines.register(false, cx);
        if matches!(this.state, State::Closed) {
            return Poll::Ready(Ok(()));
        }
        match this.poll_open(false) {
            Poll::Ready(Ok(stream)) => Pin::new(stream).poll_read(cx, output),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin + Send + 'static> WsClientIo<IO> {
    fn poll_offer<'a>(
        &mut self,
        cx: &mut Context<'_>,
        parts: impl Iterator<Item = &'a [u8]> + Clone,
    ) -> Poll<io::Result<usize>> {
        if parts.clone().all(<[u8]>::is_empty) {
            return Poll::Ready(Ok(0));
        }
        self.deadlines.register(true, cx);
        self.check_establishment_budget()?;
        if matches!(self.state, State::New(..)) && self.local_deadline_expired(true) {
            let error = local_timeout(true);
            observe_failure(&mut self.closure, &error);
            return Poll::Ready(Err(error));
        }
        if let State::New(new_state) = &self.state {
            let options = &new_state.1;
            let limit = options.max_early_data;
            if limit != 0 {
                // The compatibility rule applies to the concatenated offer.
                // One lookahead byte distinguishes an exact fit from overflow.
                let offered = prefix_len(parts.clone(), limit.saturating_add(1));
                if offered <= limit || options.strict_native_wire_budget {
                    let accepted = offered.min(limit);
                    let mut early = Vec::with_capacity(accepted);
                    extend_prefix(&mut early, parts, accepted)?;
                    self.start(early)?;
                    return Poll::Ready(Ok(accepted));
                }
            }
        }
        match self.poll_open(true) {
            Poll::Ready(Ok(stream)) => stream.poll_binary(cx, parts),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncWrite for WsClientIo<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_offer(cx, std::iter::once(input))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().poll_offer(cx, bufs.iter().map(|part| &**part))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.deadlines.register(true, cx);
        if matches!(this.state, State::New(..) | State::Closed) {
            return Poll::Ready(Ok(()));
        }
        match this.poll_open(true) {
            Poll::Ready(Ok(stream)) => Pin::new(stream).poll_flush(cx),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.deadlines.register(true, cx);
        match &mut this.state {
            State::Open(stream) => Pin::new(stream).poll_shutdown(cx),
            State::Failed(error) => Poll::Ready(Err(error.error())),
            State::New(..) | State::Upgrading(_) | State::Closed => {
                this.retire_upgrade();
                match &this.state {
                    State::Failed(error) => Poll::Ready(Err(error.error())),
                    _ => Poll::Ready(Ok(())),
                }
            }
        }
    }
}

fn local_timeout(writing: bool) -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        if writing {
            "lazy WS write deadline expired during Upgrade"
        } else {
            "lazy WS read deadline expired during Upgrade"
        },
    )
}
