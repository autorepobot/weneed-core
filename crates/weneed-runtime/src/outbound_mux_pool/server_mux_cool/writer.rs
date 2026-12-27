// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The server owns the wire writer and each logical upload waits for real
//! channel capacity. An END is published exactly once, after accepted DATA.

use super::super::{MuxWireMsg, encode_forward_mux_frame, mux_end_msg};
use crate::vless_reverse::{MAX_MUX_TCP_CHUNK, MUX_OPT_DATA, MuxFrame, MuxStatus};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use weneed_reality_server_flight::CancellationToken;

pub(super) async fn run(
    mut writer: impl AsyncWrite + Unpin,
    mut receiver: mpsc::Receiver<MuxWireMsg>,
    cancel: CancellationToken,
    drain: CancellationToken,
) -> io::Result<()> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Ok(()),
        result = async {
            let mut finishing = false;
            loop {
                let msg = tokio::select! {
                    biased;
                    () = drain.cancelled(), if !finishing => {
                        // An XUDP migration route can retain a sender to this
                        // old carrier. Do not wait for the route to be replaced.
                        receiver.close();
                        finishing = true;
                        continue;
                    }
                    msg = receiver.recv() => msg,
                };
                let Some(msg) = msg else { break };
                let bytes = encode_forward_mux_frame(&msg.frame,msg.global_id)
                    .map_err(|_|io::ErrorKind::InvalidData)?;
                writer.write_all(&bytes).await?;
                writer.flush().await?;
            }
            writer.shutdown().await
        } => result,
    }
}

type Permit = mpsc::OwnedPermit<MuxWireMsg>;
type Reservation = Pin<Box<dyn Future<Output = io::Result<Permit>> + Send>>;

pub(super) async fn join(
    tasks: &mut tokio::task::JoinSet<io::Result<()>>,
) -> Result<(), crate::socks_async_session::AsyncSocksSessionError> {
    let direction = crate::SocksRelayDirection::Downlink;
    let error = match tasks.join_next().await {
        Some(Ok(Ok(()))) => return Ok(()),
        Some(Ok(Err(error))) => crate::SocksSessionError::RelayIo {
            direction,
            operation: crate::SocksRelayOperation::Write,
            kind: error.kind(),
        },
        Some(Err(error)) if error.is_panic() => {
            crate::SocksSessionError::RelayWorkerPanicked { direction }
        }
        _ => crate::SocksSessionError::RelayAborted,
    };
    Err(error.into())
}

pub(super) struct MuxNatWriteAdapter {
    sid: u16,
    sender: mpsc::Sender<MuxWireMsg>,
    cancel: CancellationToken,
    reservation: Option<Reservation>,
    ended: bool,
}

impl MuxNatWriteAdapter {
    pub(super) const fn new(
        sid: u16,
        sender: mpsc::Sender<MuxWireMsg>,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            sid,
            sender,
            cancel,
            reservation: None,
            ended: false,
        }
    }

    fn room(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Permit>> {
        if self.cancel.is_cancelled() {
            self.reservation = None;
            return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
        }
        if self.reservation.is_none() {
            match self.sender.clone().try_reserve_owned() {
                Ok(permit) => return Poll::Ready(Ok(permit)),
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
                Err(mpsc::error::TrySendError::Full(_)) => {}
            }
        }
        let reserve = self.reservation.get_or_insert_with(|| {
            let sender = self.sender.clone();
            let cancel = self.cancel.clone();
            Box::pin(async move {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => Err(io::ErrorKind::Interrupted.into()),
                    result = sender.reserve_owned() => result.map_err(|_|io::ErrorKind::BrokenPipe.into()),
                }
            })
        });
        let permit = ready!(reserve.as_mut().poll(cx));
        self.reservation = None;
        Poll::Ready(permit)
    }

    pub(super) async fn finish(&mut self) {
        if self.shutdown().await.is_err() {
            // The destination is already closed or the carrier was cancelled.
            // No remaining upload can reuse this adapter.
            self.ended = true;
        }
    }
}

impl AsyncWrite for MuxNatWriteAdapter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.ended {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let len = buf.len().min(MAX_MUX_TCP_CHUNK);
        if len == 0 {
            return Poll::Ready(Ok(0));
        }
        let permit = ready!(self.room(cx))?;
        permit.send(MuxWireMsg::plain(MuxFrame {
            session_id: self.sid,
            status: MuxStatus::Keep,
            opt: MUX_OPT_DATA,
            target: None,
            endpoints: None,
            payload: Some(buf[..len].to_vec()),
        }));
        Poll::Ready(Ok(len))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.ended {
            let permit = ready!(self.room(cx))?;
            permit.send(mux_end_msg(self.sid));
            self.ended = true;
        }
        Poll::Ready(Ok(()))
    }
}
