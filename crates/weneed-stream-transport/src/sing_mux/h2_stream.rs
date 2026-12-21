// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Shared `H2Mux` stream IO. Request and response halves share a driver,
//! but only a completed response can be followed by a clean `NO_ERROR` reset.
use super::wire::H2_MAX_FRAME_SIZE;
use bytes::{Buf, Bytes};
use h2::{RecvStream, SendState, SendStream};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

enum Receive {
    Headers(h2::client::ResponseFuture),
    Body(RecvStream),
    Done,
    Failed(io::ErrorKind),
}

enum SendHalf {
    Open,
    Finished,
    Failed(io::ErrorKind),
}

pub(super) struct H2StreamIo {
    pub(super) send: SendStream<Bytes>,
    recv: Receive,
    current: Bytes,
    reads_response: bool,
    write: SendHalf,
}

impl H2StreamIo {
    pub(super) fn client(send: SendStream<Bytes>, response: h2::client::ResponseFuture) -> Self {
        Self {
            send,
            recv: Receive::Headers(response),
            current: Bytes::new(),
            reads_response: true,
            write: SendHalf::Open,
        }
    }

    pub(super) fn server(send: SendStream<Bytes>, recv: RecvStream) -> Self {
        Self {
            send,
            recv: Receive::Body(recv),
            current: Bytes::new(),
            reads_response: false,
            write: SendHalf::Open,
        }
    }

    // RFC 9113 section 8.1. Both facts must be remote, ordered and from
    // this stream. Keeping a response does not acknowledge an unsent upload.
    fn completed_response(
        &self,
        error: &h2::Error,
        state: &SendState,
        operation: &'static str,
    ) -> bool {
        let reset = state.remote_reset;
        let complete = self.reads_response
            && error.is_remote()
            && error.is_reset()
            && error.reason() == Some(h2::Reason::NO_ERROR)
            && reset.is_some_and(|rst| rst.after_end_stream && rst.reason == h2::Reason::NO_ERROR);
        weneed_platform_net::h2_diag_observe::note_lifecycle_event("h2mux:stream_end", || {
            format!(
                "op={operation},client={},remote={},reason={:?},after_eos={},queued={},codec={},discarded={},complete={complete}",
                self.reads_response,
                error.is_remote(),
                reset.map(|r| u32::from(r.reason)),
                reset.is_some_and(|r| r.after_end_stream),
                state.queued_data_bytes,
                state.codec_pending_data_bytes,
                state.discarded_data_bytes
            )
        });
        complete
    }

    fn check_output(&self, state: &SendState, operation: &'static str) -> io::Result<bool> {
        if let Some(error) = self.send.send_error() {
            // The reset can arrive between the drain snapshot and the
            // error read. Recheck the final snapshot after seeing a cause.
            let observed = self.send.send_state();
            if self.completed_response(&error, &observed, operation)
                && drained(&observed)
                && drained(state)
            {
                return Ok(true);
            }
            return Err(map_h2_error(&error));
        }
        if !drained(state) || state.remote_reset.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "H2Mux DATA did not drain",
            ));
        }
        Ok(false)
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        match self.write {
            SendHalf::Finished => return Poll::Ready(Ok(true)),
            SendHalf::Failed(kind) => return Poll::Ready(Err(kind.into())),
            SendHalf::Open => {}
        }
        let state = ready!(self.send.poll_send_drain(cx));
        let result = self.check_output(&state, "drain");
        if let Err(error) = &result {
            // A later codec flush epoch cannot acknowledge a failed drain.
            self.write = SendHalf::Failed(error.kind());
        }
        Poll::Ready(result)
    }

    fn finish(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !ready!(self.poll_drain(cx))?
            && let Err(error) = self.send.send_data(Bytes::new(), true)
        {
            // A peer reset racing END_STREAM can surface here as a local
            // inactive stream ID. Prefer the retained peer cause.
            if !self.check_output(&self.send.send_state(), "shutdown")? {
                return Poll::Ready(Err(map_h2_error(&error)));
            }
        }
        Poll::Ready(Ok(()))
    }
}

fn drained(state: &SendState) -> bool {
    state.queued_data_bytes == 0
        && state.codec_pending_data_bytes == 0
        && state.discarded_data_bytes == 0
        && !state.peer_excluded_by_goaway
}

impl AsyncRead for H2StreamIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let result = this.poll_input(cx, buf);
        if let Poll::Ready(Err(error)) = &result {
            this.recv = Receive::Failed(error.kind());
        }
        result
    }
}

impl H2StreamIo {
    fn poll_input(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self;
        for _ in 0..16 {
            if !this.current.is_empty() {
                let count = this.current.len().min(buf.remaining());
                buf.put_slice(&this.current[..count]);
                this.current.advance(count);
                return Poll::Ready(Ok(()));
            }
            match &mut this.recv {
                Receive::Done => return Poll::Ready(Ok(())),
                Receive::Failed(kind) => return Poll::Ready(Err((*kind).into())),
                Receive::Headers(headers) => {
                    let response = ready!(Pin::new(headers).poll(cx));
                    let response = response.map_err(|error| map_h2_error(&error))?;
                    if response.status() != http::StatusCode::OK {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("h2mux rejected stream status {}", response.status()),
                        )));
                    }
                    this.recv = Receive::Body(response.into_body());
                }
                Receive::Body(body) => match ready!(body.poll_data(cx)) {
                    Some(Ok(bytes)) => {
                        body.flow_control()
                            .release_capacity(bytes.len())
                            .map_err(|err| map_h2_error(&err))?;
                        this.current = bytes;
                    }
                    result => {
                        if let Some(Err(error)) = result
                            && !this.completed_response(&error, &this.send.send_state(), "read")
                        {
                            return Poll::Ready(Err(map_h2_error(&error)));
                        }
                        this.recv = Receive::Done;
                        return Poll::Ready(Ok(()));
                    }
                },
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn poll_payload(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let send = &mut self.send;
        let wanted = buf.len().min(H2_MAX_FRAME_SIZE as usize);
        send.reserve_capacity(wanted);
        let mut capacity = send.capacity();
        if capacity == 0 {
            capacity = match ready!(send.poll_capacity(cx)) {
                Some(Ok(n)) => n,
                Some(Err(err)) => return Poll::Ready(Err(map_h2_error(&err))),
                None => {
                    return Poll::Ready(Err(send
                        .send_error()
                        .as_ref()
                        .map_or_else(|| io::ErrorKind::BrokenPipe.into(), map_h2_error)));
                }
            };
            if capacity == 0 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }
        let take = capacity.min(wanted);
        send.send_data(Bytes::copy_from_slice(&buf[..take]), false)
            .map_err(|err| map_h2_error(send.send_error().as_ref().unwrap_or(&err)))?;
        Poll::Ready(Ok(take))
    }
}

impl AsyncWrite for H2StreamIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match self.write {
            SendHalf::Finished => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            SendHalf::Failed(kind) => return Poll::Ready(Err(kind.into())),
            SendHalf::Open => {}
        }
        let result = self.poll_payload(cx, buf);
        if let Poll::Ready(Err(error)) = &result {
            self.write = SendHalf::Failed(error.kind());
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_drain(cx).map_ok(|_| ())
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = ready!(self.finish(cx));
        self.write = match &result {
            Ok(()) => SendHalf::Finished,
            Err(error) => SendHalf::Failed(error.kind()),
        };
        Poll::Ready(result)
    }
}

pub(super) fn map_h2_error(err: &h2::Error) -> io::Error {
    if err.is_io()
        && let Some(kind) = err.get_io().map(io::Error::kind)
    {
        return weneed_platform_net::buffered_write::terminal_io_error(io::Error::new(
            kind,
            format!("h2mux stream error: {err}"),
        ));
    }
    if err.is_reset() {
        return io::Error::new(
            io::ErrorKind::ConnectionReset,
            format!("h2mux stream reset: {err}"),
        );
    }
    io::Error::other(format!("h2mux error: {err}"))
}
