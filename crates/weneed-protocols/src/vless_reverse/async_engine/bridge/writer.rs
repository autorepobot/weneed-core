// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A bridge substream owns one END slot from admission to teardown.
//! This slot remains available on cancellation and under data backpressure.
use super::super::payload::{end_frame, tcp_payload};
use super::{MUX_OPT_ERROR, MuxFrame, admission::Lease};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use tokio::io::AsyncWrite;
use tokio::sync::mpsc;

pub(super) struct Terminal {
    id: u16,
    slot: Option<mpsc::OwnedPermit<MuxFrame>>,
    // The ID stays occupied until both the application task and its last
    // writer have retired, including when an unpolled future is dropped.
    owner: Option<Arc<Lease>>,
}

impl Terminal {
    #[cfg(feature = "udp-relay")]
    pub(super) const fn id(&self) -> u16 {
        self.id
    }

    pub(super) async fn reserve(writer: &mpsc::Sender<MuxFrame>, id: u16) -> io::Result<Self> {
        let slot = writer
            .clone()
            .reserve_owned()
            .await
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        Ok(Self {
            id,
            slot: Some(slot),
            owner: None,
        })
    }

    pub(super) fn bind(&mut self, lease: Lease) -> Arc<Lease> {
        let owner = Arc::new(lease);
        self.owner = Some(Arc::clone(&owner));
        owner
    }

    pub(super) fn disarm(mut self) {
        drop(self.slot.take());
    }

    pub(super) fn reject(&mut self) {
        self.send(MUX_OPT_ERROR);
    }

    fn send(&mut self, opt: u8) {
        if let Some(slot) = self.slot.take() {
            slot.send(end_frame(self.id, opt));
        }
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        self.send(0);
    }
}

type ReserveFuture = Pin<
    Box<
        dyn Future<Output = Result<mpsc::OwnedPermit<MuxFrame>, mpsc::error::SendError<()>>> + Send,
    >,
>;

pub(super) struct BridgeTcpWriteHalf {
    writer: mpsc::Sender<MuxFrame>,
    reserve: Option<ReserveFuture>,
    terminal: Terminal,
    pair_payload_cap: Option<usize>,
}

impl BridgeTcpWriteHalf {
    pub(super) fn new(
        writer: mpsc::Sender<MuxFrame>,
        terminal: Terminal,
        pair_payload_cap: Option<usize>,
    ) -> Self {
        Self {
            writer,
            reserve: None,
            terminal,
            pair_payload_cap,
        }
    }

    pub(super) const fn preferred_write_chunk(&self) -> Option<usize> {
        self.pair_payload_cap
    }

    pub(super) fn reject(&mut self) {
        self.reserve = None;
        self.terminal.reject();
    }

    fn poll_slot(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<mpsc::OwnedPermit<MuxFrame>>> {
        if self.reserve.is_none() {
            match self.writer.clone().try_reserve_owned() {
                Ok(slot) => return Poll::Ready(Ok(slot)),
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
                Err(mpsc::error::TrySendError::Full(_)) => {}
            }
        }
        let future = self
            .reserve
            .get_or_insert_with(|| Box::pin(self.writer.clone().reserve_owned()));
        let result = ready!(future.as_mut().poll(cx));
        self.reserve = None;
        Poll::Ready(result.map_err(|_| io::ErrorKind::BrokenPipe.into()))
    }
}

impl AsyncWrite for BridgeTcpWriteHalf {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.terminal.slot.is_none() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let slot = ready!(self.poll_slot(cx))?;
        Poll::Ready(Ok(tcp_payload(
            self.terminal.id,
            data,
            self.pair_payload_cap,
            slot,
            &self.writer,
        )))
    }

    fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // A cancelled write never transferred payload to this reservation.
        self.reserve = None;
        if self.writer.is_closed() && self.terminal.slot.is_some() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        self.terminal.send(0);
        Poll::Ready(Ok(()))
    }
}
