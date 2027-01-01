// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A writable poll only observes capacity. The socket owns the subsequent
//! `try_send`, so a poller must never keep a slot.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use quinn::UdpPoller;
use tokio::sync::{Notify, futures::OwnedNotified, mpsc};

use super::OutPacket;

pub(super) fn channel(capacity: usize) -> (Sender, Receiver) {
    let (tx, rx) = mpsc::channel(capacity);
    let changed = Arc::new(Notify::new());
    (
        Sender {
            tx,
            changed: changed.clone(),
        },
        Receiver { rx, changed },
    )
}

pub(super) struct Sender {
    tx: mpsc::Sender<OutPacket>,
    changed: Arc<Notify>,
}

impl Sender {
    pub(super) fn poller(&self) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(DetourPoller {
            tx: self.tx.clone(),
            changed: self.changed.clone(),
            wait: None,
        })
    }

    pub(super) fn try_send(&self, packet: OutPacket) -> io::Result<()> {
        self.tx.try_send(packet).map_err(|error| match error {
            mpsc::error::TrySendError::Full(_) => io::ErrorKind::WouldBlock.into(),
            mpsc::error::TrySendError::Closed(_) => io::ErrorKind::BrokenPipe.into(),
        })
    }
}

pub(super) struct Receiver {
    rx: mpsc::Receiver<OutPacket>,
    changed: Arc<Notify>,
}

impl Receiver {
    pub(super) async fn recv(&mut self) -> Option<OutPacket> {
        let packet = self.rx.recv().await?;
        self.on_dequeue();
        Some(packet)
    }

    fn on_dequeue(&self) {
        // Only this receiver returns capacity, one slot per receive. Producers
        // only use try_send. More than one free slot after the release proves
        // there was room beforehand. A racing producer can take the slot
        // before this check, so zero must notify as well. Revisit this bound
        // if adding reservations, bulk receives or another way to return slots.
        if self.rx.capacity() <= 1 {
            self.changed.notify_waiters();
        }
    }
}

impl Drop for Receiver {
    fn drop(&mut self) {
        // This also covers cancellation before the route task first runs.
        self.rx.close();
        self.changed.notify_waiters();
    }
}

struct DetourPoller {
    tx: mpsc::Sender<OutPacket>,
    changed: Arc<Notify>,
    wait: Option<Pin<Box<OwnedNotified>>>,
}

impl std::fmt::Debug for DetourPoller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DetourPoller").finish_non_exhaustive()
    }
}

impl DetourPoller {
    fn readiness(&self) -> Option<io::Result<()>> {
        if self.tx.is_closed() {
            Some(Err(io::ErrorKind::BrokenPipe.into()))
        } else {
            (self.tx.capacity() > 0).then_some(Ok(()))
        }
    }
}

impl UdpPoller for DetourPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(ready) = this.readiness() {
            this.wait = None;
            return Poll::Ready(ready);
        }
        // Register before rechecking capacity. A dequeue or close racing with
        // registration is visible either to the second check or to the waker.
        let signal = this
            .wait
            .get_or_insert_with(|| Box::pin(this.changed.clone().notified_owned()));
        let changed = signal.as_mut().poll(cx).is_ready();
        if let Some(ready) = this.readiness() {
            this.wait = None;
            return Poll::Ready(ready);
        }
        if changed {
            // Another sender took the slot. Re-arm in a fresh poll so repeated
            // contention cannot keep this executor turn running indefinitely.
            this.wait = None;
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }
}

#[cfg(test)]
mod tests;
