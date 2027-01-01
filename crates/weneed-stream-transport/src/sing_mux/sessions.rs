// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::admission::Requests;
use super::driver::{Accept, FramedSession, ReceiveTimeout};
use super::frames::Framing;
use super::smux_yamux::{ActiveStream, StreamActivity};
use super::wire::{
    ACCEPT_QUEUE_CAPACITY, BRUTAL_EXCHANGE_DOMAIN, BRUTAL_MIN_SPEED_BPS, H2_CONN_WINDOW,
    H2_MAX_FRAME_SIZE, H2_PING_INTERVAL, H2_STREAM_WINDOW, MAX_STREAM_ERROR_LEN, SESSION_VERSION_1,
    SMUX_HEADER_LEN, SMUX_MAX_FRAME_SIZE, YAMUX_HEADER_LEN, YAMUX_MAX_FRAME_SIZE,
    read_uvarint_async,
};
use super::{
    Address, Arc, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, AtomicBool,
    BrutalTcpHandle, Bytes, CancellationToken, Destination, H2StreamIo,
    JoinHandle, Mutex, MuxSubStream, Ordering, SessionRequest, SingMuxClientStream,
    SingMuxPaddingStream, SingMuxProtocol, SingMuxServerStream, StreamRequest, TrackedMuxStream,
    io, map_h2_error, mpsc,
};

mod companion;
mod workers;
use workers::ClientWorkers;

const H2_FRAME_HEADER_LEN: usize = 9;
const MIN_ALIGNED_H2_SEND_FRAME_BYTES: usize = 256;

const fn sing_mux_aligned_payload(
    protocol: SingMuxProtocol,
    outer_max_plaintext: Option<usize>,
) -> Option<usize> {
    let Some(limit) = outer_max_plaintext else {
        return None;
    };
    let (overhead, max_default) = match protocol {
        SingMuxProtocol::H2Mux => (H2_FRAME_HEADER_LEN, H2_MAX_FRAME_SIZE as usize),
        SingMuxProtocol::Smux => (SMUX_HEADER_LEN, SMUX_MAX_FRAME_SIZE),
        SingMuxProtocol::Yamux => (YAMUX_HEADER_LEN, YAMUX_MAX_FRAME_SIZE),
    };
    let payload = limit.saturating_sub(overhead);
    if matches!(protocol, SingMuxProtocol::H2Mux) && payload < MIN_ALIGNED_H2_SEND_FRAME_BYTES {
        return None;
    }
    let clamped = if payload == 0 {
        1
    } else if payload < max_default {
        payload
    } else {
        max_default
    };
    Some(clamped)
}

pub(super) enum ClientSessionBackend {
    H2(Mutex<h2::client::SendRequest<Bytes>>),
    Framed(Arc<FramedSession>),
}

pub struct SingMuxClientSession {
    pub(super) backend: ClientSessionBackend,
    pub(super) preferred_write_chunk: Option<usize>,
    active_streams: Arc<StreamActivity>,
    pub(super) closed: Arc<AtomicBool>,
    pub(super) cancel: CancellationToken,
    tasks: Mutex<ClientWorkers>,
}

impl SingMuxClientSession {
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn connect<IO>(
        io: IO,
        protocol: SingMuxProtocol,
        padding: bool,
        cancel: CancellationToken,
    ) -> io::Result<Self>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::connect_with_record_budget(io, protocol, padding, None, cancel).await
    }

    /// Poll a transport companion through setup and join it with the session.
    /// A failed or cancelled handshake drops the companion before it is spawned.
    ///
    /// # Errors
    /// Returns the transport or handshake error if establishment cannot complete.
    pub async fn connect_with_driver<IO>(
        io: IO,
        protocol: SingMuxProtocol,
        padding: bool,
        cancel: CancellationToken,
        driver: impl Future<Output = io::Result<()>> + Send + 'static,
    ) -> io::Result<Self>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (io, retired) = companion::CarrierIo::track(io);
        let mut driver = Box::pin(driver);
        let mut session = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(io::ErrorKind::ConnectionAborted.into()),
            result = &mut driver => {
                result?;
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            result = Self::connect(io, protocol, padding, cancel.clone()) => result?,
        };
        session.tasks.get_mut().push(tokio::spawn(async move {
            tokio::select! {
                biased;
                () = cancel.cancelled() => {}
                _ = retired => {}
                result = driver => {
                    if result.is_err() {
                        cancel.cancel();
                    }
                }
            }
        }));
        Ok(session)
    }

    /// Connects a `sing-mux` client session with an optional outer TLS record
    /// plaintext budget so outgoing frames align to record boundaries while
    /// keeping receive limits unchanged.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn connect_with_record_budget<IO>(
        mut io: IO,
        protocol: SingMuxProtocol,
        padding: bool,
        outer_max_plaintext: Option<usize>,
        cancel: CancellationToken,
    ) -> io::Result<Self>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let req = SessionRequest {
            version: SESSION_VERSION_1,
            protocol,
            padding,
        }
        .encode()?;
        io.write_all(&req).await?;
        io.flush().await?;
        let io: Box<dyn MuxSubStream> = if padding {
            Box::new(SingMuxPaddingStream::new(io))
        } else {
            Box::new(io)
        };
        Self::start_with_stream_and_record_budget(io, protocol, outer_max_plaintext, cancel).await
    }

    pub(super) async fn start_with_stream_and_record_budget(
        io: Box<dyn MuxSubStream>,
        protocol: SingMuxProtocol,
        outer_max_plaintext: Option<usize>,
        cancel: CancellationToken,
    ) -> io::Result<Self> {
        let active_streams = Arc::new(StreamActivity::default());
        let closed = Arc::new(AtomicBool::new(false));
        let preferred_write_chunk = sing_mux_aligned_payload(protocol, outer_max_plaintext);
        match protocol {
            SingMuxProtocol::H2Mux => {
                let mut builder = h2::client::Builder::new();
                builder
                    .initial_window_size(H2_STREAM_WINDOW)
                    .initial_connection_window_size(H2_CONN_WINDOW)
                    .max_frame_size(H2_MAX_FRAME_SIZE);
                if let Some(frame_cap) = preferred_write_chunk {
                    let cap_u32 = u32::try_from(frame_cap).unwrap_or(H2_MAX_FRAME_SIZE);
                    builder.max_send_frame_size(cap_u32);
                }
                let (sender, mut conn) = builder.handshake(io).await.map_err(|err| {
                    io::Error::other(format!("h2mux client handshake failed: {err}"))
                })?;
                let ping = conn.ping_pong();
                let closed_flag = Arc::clone(&closed);
                let cancel_flag = cancel.clone();
                let ping_task = ping.map(|mut pinger| {
                    let closed_p = Arc::clone(&closed);
                    let cancel_p = cancel.clone();
                    tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                biased;
                                () = cancel_p.cancelled() => break,
                                () = tokio::time::sleep(H2_PING_INTERVAL) => {
                                    if closed_p.load(Ordering::Acquire) {
                                        break;
                                    }
                                    if pinger.send_ping(h2::Ping::opaque()).is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    })
                });
                let conn_task = tokio::spawn(async move {
                    tokio::select! {
                        biased;
                        () = cancel_flag.cancelled() => {}
                        _ = &mut conn => {}
                    }
                    closed_flag.store(true, Ordering::Release);
                });
                let mut tasks = vec![conn_task];
                if let Some(pt) = ping_task {
                    tasks.push(pt);
                }
                Ok(Self {
                    backend: ClientSessionBackend::H2(Mutex::new(sender)),
                    preferred_write_chunk,
                    active_streams,
                    closed,
                    cancel,
                    tasks: Mutex::new(ClientWorkers::new(tasks)),
                })
            }
            SingMuxProtocol::Smux | SingMuxProtocol::Yamux => {
                let framing = if protocol == SingMuxProtocol::Yamux {
                    Framing::Yamux
                } else {
                    Framing::SmuxV1
                };
                let session = FramedSession::new(framing, preferred_write_chunk);
                let tasks = session.spawn_client(io, Arc::clone(&closed), cancel.clone());
                Ok(Self {
                    backend: ClientSessionBackend::Framed(session),
                    preferred_write_chunk,
                    active_streams,
                    closed,
                    cancel,
                    tasks: Mutex::new(ClientWorkers::new(tasks)),
                })
            }
        }
    }

    #[must_use]
    pub const fn preferred_write_chunk(&self) -> Option<usize> {
        self.preferred_write_chunk
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.cancel.is_cancelled()
    }

    pub fn active_streams(&self) -> usize {
        self.active_streams.count()
    }

    /// Wait for the last logical stream to release both halves. The caller
    /// must fence new opens first when using this for graceful retirement.
    pub async fn wait_until_idle(&self) {
        self.active_streams.wait_idle().await;
    }

    /// Flush frames left by dropped logical streams before retiring an idle carrier.
    /// HTTP/2 streams use the HTTP/2 driver's own send and reset semantics.
    ///
    /// # Errors
    /// Returns an I/O error when the framed writer has already failed.
    pub async fn flush_pending_frames(&self) -> io::Result<()> {
        if let ClientSessionBackend::Framed(session) = &self.backend {
            session.output.flush_pending().await?;
        }
        Ok(())
    }

    /// True once the framed driver owns a final drain with no live stream
    /// to receive a write failure. Peer EOF can start it before pool retirement.
    #[must_use]
    pub fn idle_drain_started(&self) -> bool {
        matches!(&self.backend, ClientSessionBackend::Framed(session) if session.idle_drain_started())
    }

    /// Finish an idle framed carrier with a bidirectional EOF contract.
    /// The owner must fence opens, bound this wait and join the session on every exit.
    /// HTTP/2 retains its existing stream and connection shutdown rules.
    ///
    /// # Errors
    /// Returns an I/O error on a live stream, failed write or invalid response tail.
    pub async fn finish_idle_replies(&self) -> io::Result<()> {
        if let ClientSessionBackend::Framed(session) = &self.backend {
            session.finish_replies().await?;
        }
        Ok(())
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn open_stream(
        &self,
        request: &StreamRequest,
    ) -> io::Result<SingMuxClientStream<TrackedMuxStream>> {
        if self.is_closed() {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        let activate = || ActiveStream::new(Arc::clone(&self.active_streams));
        let tracked = match &self.backend {
            ClientSessionBackend::H2(sender) => {
                let mut guard = sender.lock().await;
                if let Err(err) = std::future::poll_fn(|cx| guard.poll_ready(cx)).await {
                    self.closed.store(true, Ordering::Release);
                    return Err(map_h2_error(&err));
                }
                let req = http::Request::builder()
                    .uri("https://localhost/")
                    .body(())
                    .map_err(|_| io::Error::other("invalid h2mux request"))?;
                let (response, send_stream) = guard
                    .send_request(req, false)
                    .map_err(|err| map_h2_error(&err))?;
                TrackedMuxStream::new(H2StreamIo::client(send_stream, response), activate())
            }
            ClientSessionBackend::Framed(session) => {
                TrackedMuxStream::new(session.open().await?, activate())
            }
        };
        SingMuxClientStream::new_with_preferred_write_chunk(
            tracked,
            request,
            self.preferred_write_chunk,
        )
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn exchange_brutal(
        &self,
        brutal: weneed_config_adapter::NativeBrutalPlan,
        tcp: Option<BrutalTcpHandle>,
    ) -> io::Result<()> {
        if !brutal.enabled {
            return Ok(());
        }
        let client_recv_bps = weneed_config_adapter::mbps_to_bps(brutal.down_mbps);
        let client_send_cfg = weneed_config_adapter::mbps_to_bps(brutal.up_mbps);
        let req = StreamRequest {
            flags: 0,
            destination: Destination {
                address: Address::Domain(BRUTAL_EXCHANGE_DOMAIN.to_owned()),
                port: 0,
            },
        };
        let mut stream = self.open_stream(&req).await?;
        stream.write_all(&client_recv_bps.to_be_bytes()).await?;
        stream.flush().await?;

        let mut status = [0u8; 1];
        stream.read_exact(&mut status).await?;
        match status[0] {
            1 => {
                let mut server_bps = [0u8; 8];
                stream.read_exact(&mut server_bps).await?;
                let _ = stream.shutdown().await;
                let server_recv_bps = u64::from_be_bytes(server_bps);
                let send_bps = client_send_cfg
                    .min(server_recv_bps)
                    .max(BRUTAL_MIN_SPEED_BPS);
                if let Some(handle) = tcp {
                    let _ = handle.apply_rate(send_bps);
                }
                Ok(())
            }
            0 => {
                let len = read_uvarint_async(&mut stream).await?;
                let clipped = len.min(MAX_STREAM_ERROR_LEN);
                let mut err_buf = vec![0u8; clipped];
                stream.read_exact(&mut err_buf).await?;
                if len > clipped {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TCP Brutal error message exceeded limit",
                    ));
                }
                let _ = stream.shutdown().await;
                let msg = String::from_utf8_lossy(&err_buf).into_owned();
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("TCP Brutal handshake rejected by server: {msg}"),
                ))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid TCP Brutal exchange status byte",
            )),
        }
    }

    pub async fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        self.cancel.cancel();
        self.tasks.lock().await.join(None).await;
    }

    pub async fn shutdown_bounded(&self, deadline: std::time::Instant) -> bool {
        self.closed.store(true, Ordering::Release);
        self.cancel.cancel();
        let Ok(mut tasks) = tokio::time::timeout_at(deadline.into(), self.tasks.lock()).await else {
            return false;
        };
        tasks.join(Some(deadline)).await
    }
}

impl Drop for SingMuxClientSession {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.cancel.cancel();
    }
}

pub struct InboundMuxStream {
    pub request: StreamRequest,
    pub stream: SingMuxServerStream<Box<dyn MuxSubStream>>,
    pub(super) _lease: crate::mux_activity::MuxLease,
}

#[derive(Debug)]
pub enum IdleCloseError {
    Flush(io::Error),
    Worker(tokio::task::JoinError),
}

pub struct SingMuxServerSession {
    activity: crate::mux_activity::MuxActivity,
    input: super::frame_end::InputEnd,
    framed: Option<Arc<FramedSession>>,
    receive_timeout: Option<ReceiveTimeout>,
    pub(super) accept_rx: mpsc::Receiver<io::Result<InboundMuxStream>>,
    pub(super) closed: Arc<AtomicBool>,
    pub(super) cancel: CancellationToken,
    pub(super) tasks: Vec<JoinHandle<()>>,
}

impl SingMuxServerSession {
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn accept_connection<IO>(
        io: IO,
        require_padding: bool,
        cancel: CancellationToken,
    ) -> io::Result<Self>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::accept_connection_with_record_budget(io, require_padding, None, cancel).await
    }

    /// Accepts a `sing-mux` server session with an optional outer TLS record
    /// plaintext budget so outgoing frames align to record boundaries while
    /// keeping receive limits unchanged.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn accept_connection_with_record_budget<IO>(
        io: IO,
        require_padding: bool,
        outer_max_plaintext: Option<usize>,
        cancel: CancellationToken,
    ) -> io::Result<Self>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::accept_with_limits(
            io,
            require_padding,
            outer_max_plaintext,
            std::time::Duration::from_secs(30),
            ACCEPT_QUEUE_CAPACITY,
            cancel,
        )
        .await
    }

    /// Use the host establishment deadline and a bounded number of
    /// unfinished stream headers per physical connection.
    ///
    /// # Errors
    /// Reports cancellation, handshake timeout or an invalid transport header.
    pub async fn accept_with_limits<IO>(
        mut io: IO,
        require_padding: bool,
        outer_max_plaintext: Option<usize>,
        timeout: std::time::Duration,
        pending: usize,
        cancel: CancellationToken,
    ) -> io::Result<Self>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let limit = if pending == 0 {
            ACCEPT_QUEUE_CAPACITY
        } else {
            pending.min(ACCEPT_QUEUE_CAPACITY)
        };
        let setup = async {
            let req = SessionRequest::read_from(&mut io).await?;
            if require_padding && !req.padding {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "sing-mux requirePadding rejected unpadded session",
                ));
            }
            let input = if req.protocol == SingMuxProtocol::H2Mux {
                super::frame_end::InputEnd::default()
            } else {
                super::frame_end::InputEnd::tracked()
            };
            let io: Box<dyn MuxSubStream> = if req.padding {
                let mut padded = SingMuxPaddingStream::new(io);
                padded.input = input.clone();
                Box::new(padded)
            } else {
                Box::new(io)
            };
            Self::start_with_stream_and_record_budget(
                io,
                req.protocol,
                outer_max_plaintext,
                timeout,
                limit,
                cancel.clone(),
                input,
            )
            .await
        };
        tokio::select! {
            biased;
            () = cancel.cancelled() => Err(io::ErrorKind::ConnectionAborted.into()),
            result = tokio::time::timeout(timeout, setup) => result.map_err(|_| io::ErrorKind::TimedOut)?,
        }
    }

    async fn start_with_stream_and_record_budget(
        io: Box<dyn MuxSubStream>,
        protocol: SingMuxProtocol,
        outer_max_plaintext: Option<usize>,
        timeout: std::time::Duration,
        pending: usize,
        cancel: CancellationToken,
        input: super::frame_end::InputEnd,
    ) -> io::Result<Self> {
        let (accept_tx, accept_rx) = mpsc::channel(pending);
        let activity;
        let mut framed = None;
        let closed = Arc::new(AtomicBool::new(false));
        let mut receive_timeout = None;
        let preferred_write_chunk = sing_mux_aligned_payload(protocol, outer_max_plaintext);
        let mut tasks = Vec::new();
        match protocol {
            SingMuxProtocol::H2Mux => {
                let mut builder = h2::server::Builder::new();
                builder
                    .initial_window_size(H2_STREAM_WINDOW)
                    .initial_connection_window_size(H2_CONN_WINDOW)
                    .max_frame_size(H2_MAX_FRAME_SIZE);
                if let Some(frame_cap) = preferred_write_chunk {
                    let cap_u32 = u32::try_from(frame_cap).unwrap_or(H2_MAX_FRAME_SIZE);
                    builder.max_send_frame_size(cap_u32);
                }
                let mut conn = builder.handshake(io).await.map_err(|err| {
                    io::Error::other(format!("h2mux server handshake failed: {err}"))
                })?;
                let cancel_flag = cancel.clone();
                let closed_flag = Arc::clone(&closed);
                let mut requests = Requests::new(accept_tx, timeout, preferred_write_chunk);
                activity = requests.activity.clone();
                tasks.push(tokio::spawn(async move {
                    loop {
                        let next = tokio::select! {
                            biased;
                            () = cancel_flag.cancelled() => break,
                            res = conn.accept() => res,
                        };
                        match next {
                            Some(Ok((req, mut respond))) => {
                                let slot = match requests.reserve() {
                                    Ok(Some(slot)) => slot,
                                    Ok(None) => {
                                        respond.send_reset(h2::Reason::REFUSED_STREAM);
                                        continue;
                                    }
                                    Err(_) => break,
                                };
                                let Ok(resp) = http::Response::builder()
                                    .status(http::StatusCode::OK)
                                    .body(())
                                else {
                                    break;
                                };
                                let Ok(send_stream) = respond.send_response(resp, false) else {
                                    continue;
                                };
                                let recv_stream = req.into_body();
                                let stream = H2StreamIo::server(send_stream, recv_stream);
                                requests.start(slot, Box::new(stream));
                            }
                            Some(Err(_)) | None => break,
                        }
                    }
                    closed_flag.store(true, Ordering::Release);
                    requests.shutdown().await;
                }));
            }
            SingMuxProtocol::Smux | SingMuxProtocol::Yamux => {
                let framing = if protocol == SingMuxProtocol::Yamux {
                    Framing::Yamux
                } else {
                    Framing::SmuxV1
                };
                let session = FramedSession::new(framing, preferred_write_chunk);
                receive_timeout = Some(session.receive_timeout.clone());
                framed = Some(Arc::clone(&session));
                let mut requests = Requests::new(accept_tx, timeout, preferred_write_chunk);
                requests.input = input.clone();
                activity = requests.activity.clone();
                tasks.push(session.spawn(
                    io,
                    Accept::Server(requests),
                    Arc::clone(&closed),
                    cancel.clone(),
                ));
            }
        }
        Ok(Self {
            activity,
            input,
            framed,
            receive_timeout,
            accept_rx,
            closed,
            cancel,
            tasks,
        })
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn accept_stream(&mut self) -> io::Result<Option<InboundMuxStream>> {
        self.accept_stream_until_idle(None).await
    }

    /// Stop accepting only after both pending admissions and handlers are gone.
    ///
    /// # Errors
    /// Returns a transport error reported by the session driver.
    pub async fn accept_stream_until_idle(
        &mut self,
        timeout: Option<std::time::Duration>,
    ) -> io::Result<Option<InboundMuxStream>> {
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => Ok(None),
            () = self.activity.retire_when_idle(timeout) => Ok(None),
            res = self.accept_rx.recv() => match res {
                Some(Ok(stream)) => Ok(Some(stream)),
                Some(Err(err)) => Err(err),
                None => self.framing_failure().map_or(Ok(None), |kind| Err(kind.into())),
            }
        }
    }

    /// An interrupted frame may only become visible when the reader is
    /// joined for retirement. Query again after that join.
    #[must_use]
    pub fn framing_failure(&self) -> Option<io::ErrorKind> {
        self.input.failure()
    }

    /// A blocked inbound delivery expired, even if sibling streams later
    /// completed normally. Inspect this after the accept loop terminates.
    #[must_use]
    pub fn receive_timed_out(&self) -> bool {
        self.receive_timeout
            .as_ref()
            .is_some_and(ReceiveTimeout::recorded)
    }

    /// The idle gate has sealed all further stream admissions.
    #[must_use]
    pub fn idle_retired(&self) -> bool {
        self.activity.retired()
    }

    /// Release both transport halves only after all pending writes have
    /// passed the driver. The owner supplies a deadline for the entire close.
    ///
    /// # Errors
    /// Propagates flush and driver task failures.
    pub async fn finish_idle(&mut self) -> Result<(), IdleCloseError> {
        if !self.idle_retired() {
            return Err(IdleCloseError::Flush(io::ErrorKind::InvalidInput.into()));
        }
        if let Some(session) = &self.framed {
            session.output.flush_pending().await.map_err(IdleCloseError::Flush)?;
        }
        self.close();
        while let Some(task) = self.tasks.last_mut() {
            let joined = task.await;
            self.tasks.pop();
            joined.map_err(IdleCloseError::Worker)?;
        }
        Ok(())
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.cancel.cancel();
    }
}

impl Drop for SingMuxServerSession {
    fn drop(&mut self) {
        self.close();
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// Server-side raw `smux` v1 session for Trojan-Go `CMD = 0x7F` multiplexing (`KeepAliveDisabled = true`).
pub struct TrojanGoSmuxServerSession {
    receive_timeout: ReceiveTimeout,
    pub(super) accept_rx: mpsc::Receiver<Box<dyn MuxSubStream>>,
    pub(super) closed: Arc<AtomicBool>,
    pub(super) cancel: CancellationToken,
    pub(super) task: JoinHandle<()>,
}

impl TrojanGoSmuxServerSession {
    pub fn accept_connection<IO>(io: IO, cancel: CancellationToken) -> Self
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (accept_tx, accept_rx) = mpsc::channel(ACCEPT_QUEUE_CAPACITY);
        let closed = Arc::new(AtomicBool::new(false));
        let session = FramedSession::new(Framing::SmuxV1, None);
        let task = session.spawn(
            Box::new(io),
            Accept::RawV1(accept_tx),
            Arc::clone(&closed),
            cancel.clone(),
        );
        Self {
            receive_timeout: session.receive_timeout.clone(),
            accept_rx,
            closed,
            cancel,
            task,
        }
    }

    pub async fn accept_stream(&mut self) -> Option<Box<dyn MuxSubStream>> {
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => None,
            sub = self.accept_rx.recv() => sub,
        }
    }

    /// Reports a prior receive stall without cancelling healthy streams.
    #[must_use]
    pub fn receive_timed_out(&self) -> bool {
        self.receive_timeout.recorded()
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.cancel.cancel();
    }
}

impl Drop for TrojanGoSmuxServerSession {
    fn drop(&mut self) {
        self.close();
        self.task.abort();
    }
}

#[cfg(test)]
mod companion_tests;

#[cfg(test)]
mod peer_end_tests;

#[cfg(test)]
mod bounded_shutdown_tests {
    use super::*;
    use std::time::{Duration, Instant};

    pub(super) fn test_session(task: JoinHandle<()>, cancel: CancellationToken) -> SingMuxClientSession {
        SingMuxClientSession {
            backend: ClientSessionBackend::Framed(FramedSession::new(Framing::SmuxV1, None)),
            preferred_write_chunk: None,
            active_streams: Arc::new(StreamActivity::default()),
            closed: Arc::new(AtomicBool::new(false)),
            cancel,
            tasks: Mutex::new(ClientWorkers::new(vec![task])),
        }
    }

    #[tokio::test]
    async fn shutdown_bounded_returns_true_when_tasks_exit_cleanly() {
        let cancel = CancellationToken::new();
        let worker_cancel = cancel.clone();
        let task = tokio::spawn(async move {
            worker_cancel.cancelled().await;
        });
        let session = test_session(task, cancel);
        assert!(
            session
                .shutdown_bounded(Instant::now() + Duration::from_secs(5))
                .await
        );
    }

    #[tokio::test]
    async fn shutdown_bounded_aborts_stalled_driver_past_deadline() {
        let cancel = CancellationToken::new();
        let task = tokio::spawn(async {
            std::future::pending::<()>().await;
        });
        let session = test_session(task, cancel);
        assert!(
            !session
                .shutdown_bounded(Instant::now() + Duration::from_millis(50))
                .await
        );
    }
}
