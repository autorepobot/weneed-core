// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The server owns the wire writer and each logical upload waits for real
//! channel capacity. An END is published exactly once, after accepted DATA.

use super::super::server_outbox::EndQueue;
use super::super::carrier_end::EndFailure;
use super::super::{MuxWireMsg, encode_forward_mux_frame};
use crate::vless_reverse::{MAX_MUX_TCP_CHUNK, MUX_OPT_DATA, MuxFrame, MuxStatus};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use weneed_reality_server_flight::CancellationToken;

#[cfg(test)]
mod terminal_tests;

pub(super) async fn run(
    mut writer: impl AsyncWrite + Unpin,
    mut receiver: mpsc::Receiver<MuxWireMsg>,
    cancel: CancellationToken,
    drain: CancellationToken,
    ends: EndQueue,
) -> io::Result<()> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Ok(()),
        error = ends.failure() => Err(error),
        result = async {
            let mut finishing = false;
            let mut data_done = false;
            loop {
                if data_done && ends.empty() {
                    break;
                }
                let msg = tokio::select! {
                    biased;
                    () = drain.cancelled(), if !finishing => {
                        // An XUDP migration route can retain a sender to this
                        // old carrier. Do not wait for the route to be replaced.
                        receiver.close();
                        ends.seal();
                        finishing = true;
                        continue;
                    }
                    end = ends.next() => {
                        let id = end?;
                        // Drain only the already admitted prefix. New traffic
                        // cannot starve a rejection or overtake its deadline.
                        for _ in 0..receiver.len() {
                            let frame=receiver.recv().await.ok_or(io::ErrorKind::BrokenPipe)?;
                            write_frame(&mut writer,frame).await?;
                        }
                        write_frame(&mut writer,ends.message(id)?).await?;
                        ends.flushed(id)?;
                        continue;
                    }
                    msg = receiver.recv(), if !data_done => msg,
                };
                let Some(msg) = msg else {
                    // An explicit XUDP END remains owned after carrier EOF.
                    // A migrated route without an END has no reservation.
                    data_done = true;
                    continue;
                };
                write_frame(&mut writer,msg).await?;
            }
            ends.check()?;
            ends.shutdown_started().cancel();
            writer.shutdown().await
        } => result,
    }
}

async fn write_frame(writer: &mut (impl AsyncWrite + Unpin), msg: MuxWireMsg) -> io::Result<()> {
    let bytes = encode_forward_mux_frame(&msg.frame, msg.global_id)
        .map_err(|_| io::ErrorKind::InvalidData)?;
    writer.write_all(&bytes).await?;
    writer.flush().await
}

type Permit = mpsc::OwnedPermit<MuxWireMsg>;
type Reservation = Pin<Box<dyn Future<Output = io::Result<Permit>> + Send>>;

pub(super) async fn join(
    tasks: &mut tokio::task::JoinSet<io::Result<()>>,
    shutting_down: &CancellationToken,
    deadline: tokio::time::Instant,
) -> Result<(), EndFailure> {
    match tokio::time::timeout_at(deadline, tasks.join_next()).await {
        Ok(Some(Ok(Ok(())))) => Ok(()),
        Ok(Some(Ok(Err(error)))) if shutting_down.is_cancelled() => Err(EndFailure::Shutdown(error.kind())),
        Ok(Some(Ok(Err(error)))) => Err(EndFailure::Write(error.kind())),
        Ok(Some(Err(error))) if error.is_panic() => Err(EndFailure::Panicked),
        Ok(_) => Err(EndFailure::Aborted),
        Err(_) if shutting_down.is_cancelled() => Err(EndFailure::Shutdown(io::ErrorKind::TimedOut)),
        Err(_) => Err(EndFailure::Write(io::ErrorKind::TimedOut)),
    }
}

pub(super) struct MuxNatWriteAdapter {
    sid: u16,
    sender: mpsc::Sender<MuxWireMsg>,
    cancel: CancellationToken,
    ends: EndQueue,
    reservation: Option<Reservation>,
    ended: bool,
}

impl MuxNatWriteAdapter {
    pub(super) const fn new(
        sid: u16,
        sender: mpsc::Sender<MuxWireMsg>,
        cancel: CancellationToken,
        ends: EndQueue,
    ) -> Self {
        Self {
            sid,
            sender,
            cancel,
            ends,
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

    pub(super) fn finish(&mut self) {
        self.reservation = None;
        if !self.ended && !self.cancel.is_cancelled() && !self.sender.is_closed() {
            self.request_end();
        }
    }

    fn request_end(&mut self) {
        self.ends.enqueue(self.sid);
        self.ended = true;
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

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.ended {
            self.reservation = None;
            if self.cancel.is_cancelled() {
                return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
            }
            if self.sender.is_closed() {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            // Reserve the same terminal as the dispatcher's fallback. The
            // wire owner flushes the accepted DATA prefix before this END.
            self.request_end();
        }
        Poll::Ready(self.ends.check())
    }
}
