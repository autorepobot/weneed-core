// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{Bytes, BytesMut, SMUX_HEADER_LEN, BufMut, Pin, Future, mpsc, io, Arc, AtomicU32, Notify, AtomicBool, AsyncRead, Context, ReadBuf, Poll, Buf, SMUX_VERSION_2, SMUX_DEFAULT_WINDOW, SMUX_CMD_UPD, AsyncWrite, Ordering, SMUX_MAX_FRAME_SIZE, SMUX_CMD_PSH, SMUX_CMD_FIN, YAMUX_TYPE_DATA, YAMUX_HEADER_LEN, YAMUX_VERSION, YAMUX_INITIAL_WINDOW, YAMUX_TYPE_WINDOW_UPDATE, YAMUX_MAX_FRAME_SIZE, YAMUX_FLAG_FIN, MuxSubStream, AtomicUsize};

pub(super) struct SmuxOutboundFrame {
    pub(super) version: u8,
    pub(super) cmd: u8,
    pub(super) sid: u32,
    pub(super) payload: Bytes,
}

impl SmuxOutboundFrame {
    pub(super) fn encode(&self) -> BytesMut {
        let len_u16 = u16::try_from(self.payload.len()).unwrap_or(u16::MAX);
        let mut out = BytesMut::with_capacity(SMUX_HEADER_LEN + self.payload.len());
        out.put_u8(self.version);
        out.put_u8(self.cmd);
        out.put_u16_le(len_u16);
        out.put_u32_le(self.sid);
        out.extend_from_slice(&self.payload);
        out
    }
}

type PendingSendFuture = Pin<Box<dyn Future<Output = Result<(), ()>> + Send>>;

pub(super) struct SmuxStreamState {
    pub(super) sid: u32,
    pub(super) version: u8,
    pub(super) recv_rx: mpsc::Receiver<Result<Bytes, io::Error>>,
    pub(super) recv_buf: Bytes,
    pub(super) recv_eof: bool,
    pub(super) consumed_since_upd: u32,
    pub(super) peer_window: Arc<AtomicU32>,
    pub(super) peer_window_notify: Arc<Notify>,
    pub(super) peer_fin: Arc<AtomicBool>,
    pub(super) writer_tx: mpsc::Sender<SmuxOutboundFrame>,
    pub(super) max_send_payload: usize,
    pub(super) send_fin_sent: bool,
    pub(super) pending_send: Option<PendingSendFuture>,
}

impl AsyncRead for SmuxStreamState {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if !this.recv_buf.is_empty() {
                let take = this.recv_buf.len().min(buf.remaining());
                buf.put_slice(this.recv_buf.get(..take).unwrap_or(&this.recv_buf));
                this.recv_buf.advance(take);
                if this.version == SMUX_VERSION_2 {
                    let take_u32 = u32::try_from(take).unwrap_or(u32::MAX);
                    this.consumed_since_upd = this.consumed_since_upd.saturating_add(take_u32);
                    if this.consumed_since_upd >= SMUX_DEFAULT_WINDOW / 2 {
                        let upd_consumed = this.consumed_since_upd;
                        let mut payload = BytesMut::with_capacity(8);
                        payload.put_u32_le(upd_consumed);
                        payload.put_u32_le(SMUX_DEFAULT_WINDOW);
                        if this
                            .writer_tx
                            .try_send(SmuxOutboundFrame {
                                version: this.version,
                                cmd: SMUX_CMD_UPD,
                                sid: this.sid,
                                payload: payload.freeze(),
                            })
                            .is_ok()
                        {
                            this.consumed_since_upd = 0;
                        }
                    }
                }
                return Poll::Ready(Ok(()));
            }
            if this.recv_eof {
                return Poll::Ready(Ok(()));
            }
            match this.recv_rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    this.recv_eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(err))) => {
                    this.recv_eof = true;
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    if chunk.is_empty() {
                        this.recv_eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.recv_buf = chunk;
                }
            }
        }
    }
}

impl AsyncWrite for SmuxStreamState {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.send_fin_sent {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(fut) = &mut this.pending_send {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(())) => {
                    this.pending_send = None;
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
                }
                Poll::Ready(Ok(())) => {
                    this.pending_send = None;
                }
            }
        }
        let send_limit = this.max_send_payload.clamp(1, SMUX_MAX_FRAME_SIZE);
        let max_take = if this.version == SMUX_VERSION_2 {
            let win = this.peer_window.load(Ordering::Acquire);
            if win == 0 {
                let notify = Arc::clone(&this.peer_window_notify);
                this.pending_send = Some(Box::pin(async move {
                    notify.notified().await;
                    Ok(())
                }));
                if let Some(fut) = &mut this.pending_send
                    && fut.as_mut().poll(cx).is_pending()
                {
                    return Poll::Pending;
                }
                this.pending_send = None;
            }
            let win = this.peer_window.load(Ordering::Acquire);
            if win == 0 {
                return Poll::Pending;
            }
            let cap = usize::try_from(win).unwrap_or(send_limit);
            buf.len().min(send_limit).min(cap)
        } else {
            buf.len().min(send_limit)
        };
        if max_take == 0 {
            return Poll::Pending;
        }
        match this.writer_tx.try_reserve() {
            Ok(permit) => {
                if this.version == SMUX_VERSION_2 {
                    let sub = u32::try_from(max_take).unwrap_or(u32::MAX);
                    let _ = this.peer_window.try_update(
                        Ordering::AcqRel,
                        Ordering::Acquire,
                        |cur| Some(cur.saturating_sub(sub)),
                    );
                }
                permit.send(SmuxOutboundFrame {
                    version: this.version,
                    cmd: SMUX_CMD_PSH,
                    sid: this.sid,
                    payload: Bytes::copy_from_slice(buf.get(..max_take).unwrap_or(buf)),
                });
                Poll::Ready(Ok(max_take))
            }
            Err(mpsc::error::TrySendError::Closed(())) => {
                Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)))
            }
            Err(mpsc::error::TrySendError::Full(())) => {
                let tx = this.writer_tx.clone();
                this.pending_send = Some(Box::pin(async move {
                    tx.reserve().await.map(|_| ()).map_err(|_| ())
                }));
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.send_fin_sent {
            self.send_fin_sent = true;
            let _ = self.writer_tx.try_send(SmuxOutboundFrame {
                version: self.version,
                cmd: SMUX_CMD_FIN,
                sid: self.sid,
                payload: Bytes::new(),
            });
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for SmuxStreamState {
    fn drop(&mut self) {
        if !self.send_fin_sent && !self.peer_fin.load(Ordering::Acquire) {
            let _ = self.writer_tx.try_send(SmuxOutboundFrame {
                version: self.version,
                cmd: SMUX_CMD_FIN,
                sid: self.sid,
                payload: Bytes::new(),
            });
        }
    }
}

// ============================================================================
// Yamux
// ============================================================================

pub(super) struct YamuxOutboundFrame {
    pub(super) frame_type: u8,
    pub(super) flags: u16,
    pub(super) sid: u32,
    pub(super) length: u32,
    pub(super) payload: Bytes,
}

impl YamuxOutboundFrame {
    pub(super) fn encode(&self) -> BytesMut {
        let len_field = if self.frame_type == YAMUX_TYPE_DATA {
            u32::try_from(self.payload.len()).unwrap_or(u32::MAX)
        } else {
            self.length
        };
        let mut out = BytesMut::with_capacity(YAMUX_HEADER_LEN + self.payload.len());
        out.put_u8(YAMUX_VERSION);
        out.put_u8(self.frame_type);
        out.put_u16(self.flags);
        out.put_u32(self.sid);
        out.put_u32(len_field);
        out.extend_from_slice(&self.payload);
        out
    }
}

pub(super) struct YamuxStreamState {
    pub(super) sid: u32,
    pub(super) recv_rx: mpsc::Receiver<Result<Bytes, io::Error>>,
    pub(super) recv_buf: Bytes,
    pub(super) recv_eof: bool,
    pub(super) consumed_since_upd: u32,
    pub(super) send_window: Arc<AtomicU32>,
    pub(super) send_window_notify: Arc<Notify>,
    pub(super) peer_closed: Arc<AtomicBool>,
    pub(super) writer_tx: mpsc::Sender<YamuxOutboundFrame>,
    pub(super) max_send_payload: usize,
    pub(super) send_fin_sent: bool,
    pub(super) pending_wait: Option<PendingSendFuture>,
}

impl AsyncRead for YamuxStreamState {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if !this.recv_buf.is_empty() {
                let take = this.recv_buf.len().min(buf.remaining());
                buf.put_slice(this.recv_buf.get(..take).unwrap_or(&this.recv_buf));
                this.recv_buf.advance(take);
                let take_u32 = u32::try_from(take).unwrap_or(u32::MAX);
                this.consumed_since_upd = this.consumed_since_upd.saturating_add(take_u32);
                if this.consumed_since_upd >= YAMUX_INITIAL_WINDOW / 2 {
                    let delta = this.consumed_since_upd;
                    if this
                        .writer_tx
                        .try_send(YamuxOutboundFrame {
                            frame_type: YAMUX_TYPE_WINDOW_UPDATE,
                            flags: 0,
                            sid: this.sid,
                            length: delta,
                            payload: Bytes::new(),
                        })
                        .is_ok()
                    {
                        this.consumed_since_upd = 0;
                    }
                }
                return Poll::Ready(Ok(()));
            }
            if this.recv_eof {
                return Poll::Ready(Ok(()));
            }
            match this.recv_rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    this.recv_eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(err))) => {
                    this.recv_eof = true;
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    if chunk.is_empty() {
                        this.recv_eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.recv_buf = chunk;
                }
            }
        }
    }
}

impl AsyncWrite for YamuxStreamState {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.send_fin_sent {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(fut) = &mut this.pending_wait {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(())) => {
                    this.pending_wait = None;
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
                }
                Poll::Ready(Ok(())) => {
                    this.pending_wait = None;
                }
            }
        }
        let send_limit = this.max_send_payload.clamp(1, YAMUX_MAX_FRAME_SIZE);
        let win = this.send_window.load(Ordering::Acquire);
        if win == 0 {
            let notify = Arc::clone(&this.send_window_notify);
            this.pending_wait = Some(Box::pin(async move {
                notify.notified().await;
                Ok(())
            }));
            if let Some(fut) = &mut this.pending_wait
                && fut.as_mut().poll(cx).is_pending()
            {
                return Poll::Pending;
            }
            this.pending_wait = None;
        }
        let win = this.send_window.load(Ordering::Acquire);
        if win == 0 {
            return Poll::Pending;
        }
        let cap = usize::try_from(win).unwrap_or(send_limit);
        let take = buf.len().min(send_limit).min(cap);
        match this.writer_tx.try_reserve() {
            Ok(permit) => {
                let sub = u32::try_from(take).unwrap_or(u32::MAX);
                let _ = this.send_window.try_update(
                    Ordering::AcqRel,
                    Ordering::Acquire,
                    |cur| Some(cur.saturating_sub(sub)),
                );
                permit.send(YamuxOutboundFrame {
                    frame_type: YAMUX_TYPE_DATA,
                    flags: 0,
                    sid: this.sid,
                    length: sub,
                    payload: Bytes::copy_from_slice(buf.get(..take).unwrap_or(buf)),
                });
                Poll::Ready(Ok(take))
            }
            Err(mpsc::error::TrySendError::Closed(())) => {
                Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)))
            }
            Err(mpsc::error::TrySendError::Full(())) => {
                let tx = this.writer_tx.clone();
                this.pending_wait = Some(Box::pin(async move {
                    tx.reserve().await.map(|_| ()).map_err(|_| ())
                }));
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.send_fin_sent {
            self.send_fin_sent = true;
            let _ = self.writer_tx.try_send(YamuxOutboundFrame {
                frame_type: YAMUX_TYPE_DATA,
                flags: YAMUX_FLAG_FIN,
                sid: self.sid,
                length: 0,
                payload: Bytes::new(),
            });
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for YamuxStreamState {
    fn drop(&mut self) {
        if !self.send_fin_sent && !self.peer_closed.load(Ordering::Acquire) {
            let _ = self.writer_tx.try_send(YamuxOutboundFrame {
                frame_type: YAMUX_TYPE_DATA,
                flags: YAMUX_FLAG_FIN,
                sid: self.sid,
                length: 0,
                payload: Bytes::new(),
            });
        }
    }
}

// ============================================================================
// Unified Client & Server Sessions
// ============================================================================

pub struct TrackedMuxStream {
    pub(super) inner: Box<dyn MuxSubStream>,
    pub(super) active_counter: Arc<AtomicUsize>,
}

impl TrackedMuxStream {
    pub(super) fn new<S: MuxSubStream>(inner: S, active_counter: Arc<AtomicUsize>) -> Self {
        Self {
            inner: Box::new(inner),
            active_counter,
        }
    }
}

impl AsyncRead for TrackedMuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TrackedMuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

impl Drop for TrackedMuxStream {
    fn drop(&mut self) {
        self.active_counter.fetch_sub(1, Ordering::AcqRel);
    }
}

