// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{Mutex, Bytes, mpsc, SmuxOutboundFrame, AtomicU32, Arc, BTreeMap, YamuxOutboundFrame, io, Notify, AtomicBool, AtomicUsize, CancellationToken, JoinHandle, AsyncRead, AsyncWrite, SingMuxProtocol, SessionRequest, SESSION_VERSION_1, AsyncWriteExt, MuxSubStream, SingMuxPaddingStream, H2_STREAM_WINDOW, H2_CONN_WINDOW, H2_MAX_FRAME_SIZE, H2_PING_INTERVAL, Ordering, WRITER_QUEUE_CAPACITY, StreamRequest, SingMuxClientStream, TrackedMuxStream, map_h2_error, H2ClientStreamIo, STREAM_CHANNEL_CAPACITY, SMUX_DEFAULT_WINDOW, SMUX_VERSION_1, SMUX_CMD_SYN, SmuxStreamState, YAMUX_INITIAL_WINDOW, YAMUX_TYPE_WINDOW_UPDATE, YAMUX_FLAG_SYN, YamuxStreamState, BrutalTcpHandle, Destination, Address, BRUTAL_EXCHANGE_DOMAIN, AsyncReadExt, BRUTAL_MIN_SPEED_BPS, read_uvarint_async, MAX_STREAM_ERROR_LEN, SingMuxServerStream, ACCEPT_QUEUE_CAPACITY, H2ServerStreamIo, SMUX_HEADER_LEN, SMUX_MAX_OPEN_BUFFER, SMUX_VERSION_2, SMUX_MAX_FRAME_SIZE, SMUX_CMD_NOP, SMUX_CMD_PSH, SMUX_CMD_FIN, SMUX_CMD_UPD, YAMUX_HEADER_LEN, YAMUX_MAX_FRAME_SIZE, YAMUX_VERSION, YAMUX_TYPE_DATA, YAMUX_TYPE_PING, YAMUX_FLAG_ACK, YAMUX_FLAG_FIN, YAMUX_FLAG_RST};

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
    Smux {
        writer_tx: mpsc::Sender<SmuxOutboundFrame>,
        next_sid: AtomicU32,
        streams: Arc<Mutex<BTreeMap<u32, SmuxPeerEntry>>>,
        max_send_payload: usize,
    },
    Yamux {
        writer_tx: mpsc::Sender<YamuxOutboundFrame>,
        next_sid: AtomicU32,
        streams: Arc<Mutex<BTreeMap<u32, YamuxPeerEntry>>>,
        max_send_payload: usize,
    },
}

pub(super) struct SmuxPeerEntry {
    pub(super) tx: mpsc::Sender<Result<Bytes, io::Error>>,
    pub(super) peer_window: Arc<AtomicU32>,
    pub(super) peer_window_notify: Arc<Notify>,
    pub(super) peer_fin: Arc<AtomicBool>,
}

pub(super) struct YamuxPeerEntry {
    pub(super) tx: mpsc::Sender<Result<Bytes, io::Error>>,
    pub(super) send_window: Arc<AtomicU32>,
    pub(super) send_window_notify: Arc<Notify>,
    pub(super) peer_closed: Arc<AtomicBool>,
}

pub struct SingMuxClientSession {
    pub(super) backend: ClientSessionBackend,
    pub(super) preferred_write_chunk: Option<usize>,
    pub(super) active_streams: Arc<AtomicUsize>,
    pub(super) closed: Arc<AtomicBool>,
    pub(super) cancel: CancellationToken,
    pub(super) tasks: Mutex<Vec<JoinHandle<()>>>,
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

    #[allow(
        clippy::too_many_lines,
        reason = "Keep protocol dispatch and driver startup for h2mux, smux, and yamux in one constructor"
    )]
    pub(super) async fn start_with_stream_and_record_budget(
        io: Box<dyn MuxSubStream>,
        protocol: SingMuxProtocol,
        outer_max_plaintext: Option<usize>,
        cancel: CancellationToken,
    ) -> io::Result<Self> {
        let active_streams = Arc::new(AtomicUsize::new(0));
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
                let (sender, mut conn) = builder
                    .handshake(io)
                    .await
                    .map_err(|err| io::Error::other(format!("h2mux client handshake failed: {err}")))?;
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
                    tasks: Mutex::new(tasks),
                })
            }
            SingMuxProtocol::Smux => {
                let max_send_payload = preferred_write_chunk.unwrap_or(SMUX_MAX_FRAME_SIZE);
                let (writer_tx, writer_rx) = mpsc::channel(WRITER_QUEUE_CAPACITY);
                let streams: Arc<Mutex<BTreeMap<u32, SmuxPeerEntry>>> =
                    Arc::new(Mutex::new(BTreeMap::new()));
                let task = spawn_smux_driver(
                    io,
                    writer_rx,
                    writer_tx.clone(),
                    Arc::clone(&streams),
                    None,
                    max_send_payload,
                    preferred_write_chunk,
                    Arc::clone(&closed),
                    cancel.clone(),
                );
                Ok(Self {
                    backend: ClientSessionBackend::Smux {
                        writer_tx,
                        next_sid: AtomicU32::new(1),
                        streams,
                        max_send_payload,
                    },
                    preferred_write_chunk,
                    active_streams,
                    closed,
                    cancel,
                    tasks: Mutex::new(vec![task]),
                })
            }
            SingMuxProtocol::Yamux => {
                let max_send_payload = preferred_write_chunk.unwrap_or(YAMUX_MAX_FRAME_SIZE);
                let (writer_tx, writer_rx) = mpsc::channel(WRITER_QUEUE_CAPACITY);
                let streams: Arc<Mutex<BTreeMap<u32, YamuxPeerEntry>>> =
                    Arc::new(Mutex::new(BTreeMap::new()));
                let task = spawn_yamux_driver(
                    io,
                    writer_rx,
                    writer_tx.clone(),
                    Arc::clone(&streams),
                    None,
                    max_send_payload,
                    preferred_write_chunk,
                    Arc::clone(&closed),
                    cancel.clone(),
                );
                Ok(Self {
                    backend: ClientSessionBackend::Yamux {
                        writer_tx,
                        next_sid: AtomicU32::new(1),
                        streams,
                        max_send_payload,
                    },
                    preferred_write_chunk,
                    active_streams,
                    closed,
                    cancel,
                    tasks: Mutex::new(vec![task]),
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
        self.active_streams.load(Ordering::Acquire)
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Keep per-protocol stream open, registration, and rollback in one atomic method"
    )]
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
        self.active_streams.fetch_add(1, Ordering::AcqRel);
        let res: io::Result<TrackedMuxStream> = match &self.backend {
            ClientSessionBackend::H2(sender) => {
                let mut guard = sender.lock().await;
                let ready = std::future::poll_fn(|cx| guard.poll_ready(cx)).await;
                if let Err(err) = ready {
                    self.closed.store(true, Ordering::Release);
                    Err(map_h2_error(&err))
                } else {
                    let req = http::Request::builder()
                        .uri("https://localhost/")
                        .body(())
                        .map_err(|_| io::Error::other("invalid h2mux request"))?;
                    let (response, send_stream) = guard
                        .send_request(req, false)
                        .map_err(|err| map_h2_error(&err))?;
                    Ok(TrackedMuxStream::new(
                        H2ClientStreamIo::new(send_stream, response),
                        Arc::clone(&self.active_streams),
                    ))
                }
            }
            ClientSessionBackend::Smux {
                writer_tx,
                next_sid,
                streams,
                max_send_payload,
            } => {
                let sid = next_sid.fetch_add(2, Ordering::Relaxed);
                let (recv_tx, recv_rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
                let peer_window = Arc::new(AtomicU32::new(SMUX_DEFAULT_WINDOW));
                let peer_window_notify = Arc::new(Notify::new());
                let peer_fin = Arc::new(AtomicBool::new(false));
                streams.lock().await.insert(
                    sid,
                    SmuxPeerEntry {
                        tx: recv_tx,
                        peer_window: Arc::clone(&peer_window),
                        peer_window_notify: Arc::clone(&peer_window_notify),
                        peer_fin: Arc::clone(&peer_fin),
                    },
                );
                if writer_tx
                    .send(SmuxOutboundFrame {
                        version: SMUX_VERSION_1,
                        cmd: SMUX_CMD_SYN,
                        sid,
                        payload: Bytes::new(),
                    })
                    .await
                    .is_err()
                {
                    streams.lock().await.remove(&sid);
                    Err(io::Error::from(io::ErrorKind::BrokenPipe))
                } else {
                    Ok(TrackedMuxStream::new(
                        SmuxStreamState {
                            sid,
                            version: SMUX_VERSION_1,
                            recv_rx,
                            recv_buf: Bytes::new(),
                            recv_eof: false,
                            consumed_since_upd: 0,
                            peer_window,
                            peer_window_notify,
                            peer_fin,
                            writer_tx: writer_tx.clone(),
                            max_send_payload: *max_send_payload,
                            send_fin_sent: false,
                            pending_send: None,
                        },
                        Arc::clone(&self.active_streams),
                    ))
                }
            }
            ClientSessionBackend::Yamux {
                writer_tx,
                next_sid,
                streams,
                max_send_payload,
            } => {
                let sid = next_sid.fetch_add(2, Ordering::Relaxed);
                let (recv_tx, recv_rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
                let send_window = Arc::new(AtomicU32::new(YAMUX_INITIAL_WINDOW));
                let send_window_notify = Arc::new(Notify::new());
                let peer_closed = Arc::new(AtomicBool::new(false));
                streams.lock().await.insert(
                    sid,
                    YamuxPeerEntry {
                        tx: recv_tx,
                        send_window: Arc::clone(&send_window),
                        send_window_notify: Arc::clone(&send_window_notify),
                        peer_closed: Arc::clone(&peer_closed),
                    },
                );
                if writer_tx
                    .send(YamuxOutboundFrame {
                        frame_type: YAMUX_TYPE_WINDOW_UPDATE,
                        flags: YAMUX_FLAG_SYN,
                        sid,
                        length: 0,
                        payload: Bytes::new(),
                    })
                    .await
                    .is_err()
                {
                    streams.lock().await.remove(&sid);
                    Err(io::Error::from(io::ErrorKind::BrokenPipe))
                } else {
                    Ok(TrackedMuxStream::new(
                        YamuxStreamState {
                            sid,
                            recv_rx,
                            recv_buf: Bytes::new(),
                            recv_eof: false,
                            consumed_since_upd: 0,
                            send_window,
                            send_window_notify,
                            peer_closed,
                            writer_tx: writer_tx.clone(),
                            max_send_payload: *max_send_payload,
                            send_fin_sent: false,
                            pending_wait: None,
                        },
                        Arc::clone(&self.active_streams),
                    ))
                }
            }
        };
        match res {
            Ok(tracked) => SingMuxClientStream::new_with_preferred_write_chunk(
                tracked,
                request,
                self.preferred_write_chunk,
            )
            .inspect_err(|_| {
                // `tracked` drops here and decrements `active_streams` if `StreamRequest::encode` fails.
            }),
            Err(err) => {
                self.active_streams.fetch_sub(1, Ordering::AcqRel);
                Err(err)
            }
        }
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
        let handles = std::mem::take(&mut *self.tasks.lock().await);
        for handle in handles {
            let _ = handle.await;
        }
    }

    pub async fn shutdown_bounded(&self, deadline: std::time::Instant) -> bool {
        self.closed.store(true, Ordering::Release);
        self.cancel.cancel();
        let handles = std::mem::take(&mut *self.tasks.lock().await);
        let mut clean = true;
        for mut handle in handles {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            match tokio::time::timeout(remaining, &mut handle).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => clean = false,
                Err(_) => {
                    clean = false;
                    handle.abort();
                    let _ = handle.await;
                }
            }
        }
        clean
    }
}

pub struct InboundMuxStream {
    pub request: StreamRequest,
    pub stream: SingMuxServerStream<Box<dyn MuxSubStream>>,
}

pub struct SingMuxServerSession {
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
        mut io: IO,
        require_padding: bool,
        outer_max_plaintext: Option<usize>,
        cancel: CancellationToken,
    ) -> io::Result<Self>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let req = SessionRequest::read_from(&mut io).await?;
        if require_padding && !req.padding {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "sing-mux requirePadding rejected unpadded session",
            ));
        }
        let io: Box<dyn MuxSubStream> = if req.padding {
            Box::new(SingMuxPaddingStream::new(io))
        } else {
            Box::new(io)
        };
        Self::start_with_stream_and_record_budget(io, req.protocol, outer_max_plaintext, cancel)
            .await
    }

    pub(super) async fn start_with_stream_and_record_budget(
        io: Box<dyn MuxSubStream>,
        protocol: SingMuxProtocol,
        outer_max_plaintext: Option<usize>,
        cancel: CancellationToken,
    ) -> io::Result<Self> {
        let (accept_tx, accept_rx) = mpsc::channel(ACCEPT_QUEUE_CAPACITY);
        let closed = Arc::new(AtomicBool::new(false));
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
                let mut conn = builder
                    .handshake(io)
                    .await
                    .map_err(|err| io::Error::other(format!("h2mux server handshake failed: {err}")))?;
                let cancel_flag = cancel.clone();
                let closed_flag = Arc::clone(&closed);
                tasks.push(tokio::spawn(async move {
                    loop {
                        let next = tokio::select! {
                            biased;
                            () = cancel_flag.cancelled() => break,
                            res = conn.accept() => res,
                        };
                        match next {
                            Some(Ok((req, mut respond))) => {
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
                                let mut stream: Box<dyn MuxSubStream> =
                                    Box::new(H2ServerStreamIo::new(send_stream, recv_stream));
                                let accept_tx = accept_tx.clone();
                                tokio::spawn(async move {
                                    if let Ok(req) = StreamRequest::read_from(&mut stream).await {
                                        let _ = accept_tx
                                            .send(Ok(InboundMuxStream {
                                                request: req,
                                                stream: SingMuxServerStream::new_with_preferred_write_chunk(
                                                    stream,
                                                    preferred_write_chunk,
                                                ),
                                            }))
                                            .await;
                                    }
                                });
                            }
                            Some(Err(_)) | None => break,
                        }
                    }
                    closed_flag.store(true, Ordering::Release);
                }));
            }
            SingMuxProtocol::Smux => {
                let max_send_payload = preferred_write_chunk.unwrap_or(SMUX_MAX_FRAME_SIZE);
                let (writer_tx, writer_rx) = mpsc::channel(WRITER_QUEUE_CAPACITY);
                let streams = Arc::new(Mutex::new(BTreeMap::new()));
                tasks.push(spawn_smux_driver(
                    io,
                    writer_rx,
                    writer_tx,
                    streams,
                    Some(accept_tx),
                    max_send_payload,
                    preferred_write_chunk,
                    Arc::clone(&closed),
                    cancel.clone(),
                ));
            }
            SingMuxProtocol::Yamux => {
                let max_send_payload = preferred_write_chunk.unwrap_or(YAMUX_MAX_FRAME_SIZE);
                let (writer_tx, writer_rx) = mpsc::channel(WRITER_QUEUE_CAPACITY);
                let streams = Arc::new(Mutex::new(BTreeMap::new()));
                tasks.push(spawn_yamux_driver(
                    io,
                    writer_rx,
                    writer_tx,
                    streams,
                    Some(accept_tx),
                    max_send_payload,
                    preferred_write_chunk,
                    Arc::clone(&closed),
                    cancel.clone(),
                ));
            }
        }
        Ok(Self {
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
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => Ok(None),
            res = self.accept_rx.recv() => match res {
                Some(Ok(stream)) => Ok(Some(stream)),
                Some(Err(err)) => Err(err),
                None => Ok(None),
            }
        }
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
        let (writer_tx, writer_rx) = mpsc::channel(WRITER_QUEUE_CAPACITY);
        let streams = Arc::new(Mutex::new(BTreeMap::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let task = spawn_smux_driver_inner(
            Box::new(io),
            writer_rx,
            writer_tx,
            streams,
            SmuxInboundMode::RawV1(accept_tx),
            SMUX_MAX_FRAME_SIZE,
            None,
            Arc::clone(&closed),
            cancel.clone(),
        );
        Self {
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

pub(super) enum SmuxInboundMode {
    None,
    SingMux(mpsc::Sender<io::Result<InboundMuxStream>>),
    RawV1(mpsc::Sender<Box<dyn MuxSubStream>>),
}

#[allow(
    clippy::too_many_arguments,
    reason = "Smux driver carries outbound frame budget alongside its existing channels and lifecycle handles"
)]
pub(super) fn spawn_smux_driver(
    io: Box<dyn MuxSubStream>,
    writer_rx: mpsc::Receiver<SmuxOutboundFrame>,
    writer_tx: mpsc::Sender<SmuxOutboundFrame>,
    streams: Arc<Mutex<BTreeMap<u32, SmuxPeerEntry>>>,
    inbound_accept: Option<mpsc::Sender<io::Result<InboundMuxStream>>>,
    max_send_payload: usize,
    preferred_write_chunk: Option<usize>,
    closed: Arc<AtomicBool>,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    let mode = match inbound_accept {
        Some(tx) => SmuxInboundMode::SingMux(tx),
        None => SmuxInboundMode::None,
    };
    spawn_smux_driver_inner(
        io,
        writer_rx,
        writer_tx,
        streams,
        mode,
        max_send_payload,
        preferred_write_chunk,
        closed,
        cancel,
    )
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Keep smux frame decode, window update, stream dispatch, and teardown in one driver loop"
)]
pub(super) fn spawn_smux_driver_inner(
    io: Box<dyn MuxSubStream>,
    mut writer_rx: mpsc::Receiver<SmuxOutboundFrame>,
    writer_tx: mpsc::Sender<SmuxOutboundFrame>,
    streams: Arc<Mutex<BTreeMap<u32, SmuxPeerEntry>>>,
    mode: SmuxInboundMode,
    max_send_payload: usize,
    preferred_write_chunk: Option<usize>,
    closed: Arc<AtomicBool>,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    let raw_v1_only = matches!(mode, SmuxInboundMode::RawV1(_));
    tokio::spawn(async move {
        let (mut rd, mut wr) = tokio::io::split(io);
        let cancel_w = cancel.clone();
        let writer_task = tokio::spawn(async move {
            loop {
                let frame = tokio::select! {
                    biased;
                    () = cancel_w.cancelled() => break,
                    item = writer_rx.recv() => match item {
                        Some(frame) => frame,
                        None => break,
                    }
                };
                let encoded = frame.encode();
                if wr.write_all(&encoded).await.is_err() {
                    break;
                }
            }
            let _ = wr.shutdown().await;
        });

        let mut hdr = [0u8; SMUX_HEADER_LEN];
        let mut peer_open_window = SMUX_MAX_OPEN_BUFFER;
        loop {
            let read_res = tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                res = rd.read_exact(&mut hdr) => res,
            };
            if read_res.is_err() {
                break;
            }
            let version = hdr[0];
            if version != SMUX_VERSION_1 && (raw_v1_only || version != SMUX_VERSION_2) {
                break;
            }
            let cmd = hdr[1];
            let len = usize::from(u16::from_le_bytes([hdr[2], hdr[3]]));
            let sid = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
            if len > SMUX_MAX_FRAME_SIZE {
                break;
            }
            let mut payload = vec![0u8; len];
            if len > 0
                && tokio::select! {
                    biased;
                    () = cancel.cancelled() => true,
                    res = rd.read_exact(&mut payload) => res.is_err(),
                }
            {
                break;
            }

            match cmd {
                SMUX_CMD_NOP => {}
                SMUX_CMD_SYN => {
                    if !matches!(mode, SmuxInboundMode::None) {
                        let (recv_tx, recv_rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
                        let peer_window = Arc::new(AtomicU32::new(SMUX_DEFAULT_WINDOW));
                        let peer_window_notify = Arc::new(Notify::new());
                        let peer_fin = Arc::new(AtomicBool::new(false));
                        {
                            let mut guard = streams.lock().await;
                            if guard.contains_key(&sid) {
                                continue;
                            }
                            guard.insert(
                                sid,
                                SmuxPeerEntry {
                                    tx: recv_tx,
                                    peer_window: Arc::clone(&peer_window),
                                    peer_window_notify: Arc::clone(&peer_window_notify),
                                    peer_fin: Arc::clone(&peer_fin),
                                },
                            );
                        }
                        let mut sub: Box<dyn MuxSubStream> = Box::new(SmuxStreamState {
                            sid,
                            version,
                            recv_rx,
                            recv_buf: Bytes::new(),
                            recv_eof: false,
                            consumed_since_upd: 0,
                            peer_window,
                            peer_window_notify,
                            peer_fin,
                            writer_tx: writer_tx.clone(),
                            max_send_payload,
                            send_fin_sent: false,
                            pending_send: None,
                        });
                        match &mode {
                            SmuxInboundMode::SingMux(accept_tx) => {
                                let tx = accept_tx.clone();
                                tokio::spawn(async move {
                                    if let Ok(req) = StreamRequest::read_from(&mut sub).await {
                                        let _ = tx
                                            .send(Ok(InboundMuxStream {
                                                request: req,
                                                stream: SingMuxServerStream::new_with_preferred_write_chunk(
                                                    sub,
                                                    preferred_write_chunk,
                                                ),
                                            }))
                                            .await;
                                    }
                                });
                            }
                            SmuxInboundMode::RawV1(accept_tx) => {
                                let tx = accept_tx.clone();
                                tokio::spawn(async move {
                                    let _ = tx.send(sub).await;
                                });
                            }
                            SmuxInboundMode::None => {}
                        }
                    }
                }
                SMUX_CMD_PSH => {
                    let entry = { streams.lock().await.get(&sid).map(|e| e.tx.clone()) };
                    if let Some(tx) = entry {
                        if version == SMUX_VERSION_2 {
                            peer_open_window = peer_open_window
                                .saturating_sub(u32::try_from(len).unwrap_or(u32::MAX));
                            let _ = peer_open_window;
                        }
                        let _ = tx.send(Ok(Bytes::from(payload))).await;
                    }
                }
                SMUX_CMD_FIN => {
                    let entry = streams.lock().await.remove(&sid);
                    if let Some(e) = entry {
                        e.peer_fin.store(true, Ordering::Release);
                        let _ = e.tx.send(Ok(Bytes::new())).await;
                    }
                }
                SMUX_CMD_UPD => {
                    if version == SMUX_VERSION_2
                        && let Some(&win_bytes) = payload.get(4..).and_then(|s| s.first_chunk::<4>())
                    {
                        let win = u32::from_le_bytes(win_bytes);
                        if let Some(e) = streams.lock().await.get(&sid) {
                            e.peer_window.store(win, Ordering::Release);
                            e.peer_window_notify.notify_waiters();
                        }
                    }
                }
                _ => break,
            }
        }
        closed.store(true, Ordering::Release);
        let mut guard = streams.lock().await;
        for (_, entry) in std::mem::take(&mut *guard) {
            entry.peer_fin.store(true, Ordering::Release);
            let _ = entry
                .tx
                .try_send(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
        }
        writer_task.abort();
    })
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Keep yamux frame decode, SYN/ACK/FIN/window dispatch, and teardown in one driver loop"
)]
pub(super) fn spawn_yamux_driver(
    io: Box<dyn MuxSubStream>,
    mut writer_rx: mpsc::Receiver<YamuxOutboundFrame>,
    writer_tx: mpsc::Sender<YamuxOutboundFrame>,
    streams: Arc<Mutex<BTreeMap<u32, YamuxPeerEntry>>>,
    inbound_accept: Option<mpsc::Sender<io::Result<InboundMuxStream>>>,
    max_send_payload: usize,
    preferred_write_chunk: Option<usize>,
    closed: Arc<AtomicBool>,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let (mut rd, mut wr) = tokio::io::split(io);
        let cancel_w = cancel.clone();
        let writer_task = tokio::spawn(async move {
            loop {
                let frame = tokio::select! {
                    biased;
                    () = cancel_w.cancelled() => break,
                    item = writer_rx.recv() => match item {
                        Some(frame) => frame,
                        None => break,
                    }
                };
                let encoded = frame.encode();
                if wr.write_all(&encoded).await.is_err() {
                    break;
                }
            }
            let _ = wr.shutdown().await;
        });

        let mut hdr = [0u8; YAMUX_HEADER_LEN];
        loop {
            let read_res = tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                res = rd.read_exact(&mut hdr) => res,
            };
            if read_res.is_err() {
                break;
            }
            if hdr[0] != YAMUX_VERSION {
                break;
            }
            let frame_type = hdr[1];
            let flags = u16::from_be_bytes([hdr[2], hdr[3]]);
            let sid = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
            let len_val = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);

            let payload = if frame_type == YAMUX_TYPE_DATA {
                let dlen = usize::try_from(len_val).unwrap_or(usize::MAX);
                if dlen > YAMUX_INITIAL_WINDOW as usize {
                    break;
                }
                let mut data = vec![0u8; dlen];
                if dlen > 0
                    && tokio::select! {
                        biased;
                        () = cancel.cancelled() => true,
                        res = rd.read_exact(&mut data) => res.is_err(),
                    }
                {
                    break;
                }
                Some(Bytes::from(data))
            } else {
                None
            };

            match frame_type {
                YAMUX_TYPE_PING => {
                    if flags & YAMUX_FLAG_SYN != 0 && flags & YAMUX_FLAG_ACK == 0 {
                        let _ = writer_tx
                            .send(YamuxOutboundFrame {
                                frame_type: YAMUX_TYPE_PING,
                                flags: YAMUX_FLAG_ACK,
                                sid: 0,
                                length: len_val,
                                payload: Bytes::new(),
                            })
                            .await;
                    }
                }
                YAMUX_TYPE_DATA | YAMUX_TYPE_WINDOW_UPDATE => {
                    if (flags & YAMUX_FLAG_SYN != 0)
                        && let Some(accept_tx) = &inbound_accept
                        && sid != 0
                    {
                        let (recv_tx, recv_rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
                        let initial_send_win = if frame_type == YAMUX_TYPE_WINDOW_UPDATE {
                            YAMUX_INITIAL_WINDOW.saturating_add(len_val)
                        } else {
                            YAMUX_INITIAL_WINDOW
                        };
                        let send_window = Arc::new(AtomicU32::new(initial_send_win));
                        let send_window_notify = Arc::new(Notify::new());
                        let peer_closed = Arc::new(AtomicBool::new(false));
                        {
                            let mut guard = streams.lock().await;
                            guard.entry(sid).or_insert_with(|| YamuxPeerEntry {
                                tx: recv_tx.clone(),
                                send_window: Arc::clone(&send_window),
                                send_window_notify: Arc::clone(&send_window_notify),
                                peer_closed: Arc::clone(&peer_closed),
                            });
                        }
                        if let Some(ref data) = payload
                            && !data.is_empty()
                        {
                            let _ = recv_tx.send(Ok(data.clone())).await;
                        }
                        if flags & (YAMUX_FLAG_FIN | YAMUX_FLAG_RST) != 0 {
                            peer_closed.store(true, Ordering::Release);
                            let _ = recv_tx.send(Ok(Bytes::new())).await;
                        }
                        let _ = writer_tx
                            .try_send(YamuxOutboundFrame {
                                frame_type: YAMUX_TYPE_WINDOW_UPDATE,
                                flags: YAMUX_FLAG_ACK,
                                sid,
                                length: 0,
                                payload: Bytes::new(),
                            });
                        let mut sub: Box<dyn MuxSubStream> = Box::new(YamuxStreamState {
                            sid,
                            recv_rx,
                            recv_buf: Bytes::new(),
                            recv_eof: false,
                            consumed_since_upd: 0,
                            send_window,
                            send_window_notify,
                            peer_closed,
                            writer_tx: writer_tx.clone(),
                            max_send_payload,
                            send_fin_sent: false,
                            pending_wait: None,
                        });
                        let tx = accept_tx.clone();
                        tokio::spawn(async move {
                            if let Ok(req) = StreamRequest::read_from(&mut sub).await {
                                let _ = tx
                                    .send(Ok(InboundMuxStream {
                                        request: req,
                                        stream: SingMuxServerStream::new_with_preferred_write_chunk(
                                            sub,
                                            preferred_write_chunk,
                                        ),
                                    }))
                                    .await;
                            }
                        });
                        continue;
                    }

                    if frame_type == YAMUX_TYPE_WINDOW_UPDATE
                        && len_val > 0
                        && let Some(entry) = streams.lock().await.get(&sid)
                    {
                        entry.send_window.fetch_add(len_val, Ordering::AcqRel);
                        entry.send_window_notify.notify_waiters();
                    }
                    if let Some(data) = payload
                        && !data.is_empty()
                    {
                        let tx = streams.lock().await.get(&sid).map(|e| e.tx.clone());
                        if let Some(tx) = tx {
                            let _ = tx.send(Ok(data)).await;
                        }
                    }
                    if flags & (YAMUX_FLAG_FIN | YAMUX_FLAG_RST) != 0 {
                        let entry = streams.lock().await.remove(&sid);
                        if let Some(e) = entry {
                            e.peer_closed.store(true, Ordering::Release);
                            let _ = e.tx.send(Ok(Bytes::new())).await;
                        }
                    }
                }
                _ => break,
            }
        }
        closed.store(true, Ordering::Release);
        let mut guard = streams.lock().await;
        for (_, entry) in std::mem::take(&mut *guard) {
            entry.peer_closed.store(true, Ordering::Release);
            let _ = entry
                .tx
                .try_send(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
        }
        writer_task.abort();
    })
}

#[cfg(test)]
mod bounded_shutdown_tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn test_session(task: JoinHandle<()>, cancel: CancellationToken) -> SingMuxClientSession {
        let (writer_tx, _writer_rx) = mpsc::channel(1);
        SingMuxClientSession {
            backend: ClientSessionBackend::Smux {
                writer_tx,
                next_sid: AtomicU32::new(1),
                streams: Arc::new(Mutex::new(BTreeMap::new())),
                max_send_payload: SMUX_MAX_FRAME_SIZE,
            },
            preferred_write_chunk: None,
            active_streams: Arc::new(AtomicUsize::new(0)),
            closed: Arc::new(AtomicBool::new(false)),
            cancel,
            tasks: Mutex::new(vec![task]),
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
        assert!(session.shutdown_bounded(Instant::now() + Duration::from_secs(5)).await);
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

