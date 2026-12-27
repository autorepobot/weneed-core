// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Client stream registration and cancellation-safe release of the two halves.

use super::super::mux_end_msg;
use super::{CancellationToken, HashMap, Mutex, MuxCoolSubstreamTx, MuxWireMsg, QueuedFrame, mpsc};
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tokio::sync::{MutexGuard, Notify, oneshot};

// A client never reuses an ID. At most one deferred END and one deferred
// removal can exist per ID, plus the final writer drain barrier.
pub(super) enum Control {
    End(u16),
    Forget(u16),
    Drain(oneshot::Sender<()>),
}

pub(in crate::outbound_mux_pool) struct Substreams {
    pub(super) replies: super::reply_drain::ReplyDrain,
    entries: Mutex<HashMap<u16, MuxCoolSubstreamTx>>,
    active: AtomicUsize,
    idle: Notify,
    control: mpsc::Sender<Control>,
    cancel: CancellationToken,
}

impl Substreams {
    pub(super) fn new(control: mpsc::Sender<Control>, cancel: CancellationToken) -> Self {
        Self {
            replies: super::reply_drain::ReplyDrain::default(),
            entries: Mutex::default(),
            active: AtomicUsize::new(0),
            idle: Notify::new(),
            control,
            cancel,
        }
    }

    pub(in crate::outbound_mux_pool) async fn lock(
        &self,
    ) -> MutexGuard<'_, HashMap<u16, MuxCoolSubstreamTx>> {
        self.entries.lock().await
    }

    pub(super) fn count(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    pub(super) async fn wait_idle(&self) {
        loop {
            let idle = self.idle.notified();
            tokio::pin!(idle);
            idle.as_mut().enable();
            if self.count() == 0 {
                return;
            }
            idle.await;
        }
    }

    fn defer(&self, work: Control) {
        if self.control.try_send(work).is_err() {
            // A closed writer cannot accept further streams. Overflow would
            // violate the lifetime cap, so fail closed in that case too.
            self.cancel.cancel();
        }
    }

    pub(super) async fn drain_writer(&self) {
        let (done, receipt) = oneshot::channel();
        self.defer(Control::Drain(done));
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => {}
            result = receipt => {
                if result.is_err() {
                    self.cancel.cancel();
                }
            }
        }
    }

    pub(super) fn lease(self: &Arc<Self>, id: u16) -> Arc<StreamLease> {
        self.active.fetch_add(1, Ordering::AcqRel);
        Arc::new(StreamLease {
            id,
            registry: Arc::clone(self),
        })
    }
}

pub(crate) struct StreamLease {
    id: u16,
    registry: Arc<Substreams>,
}

impl Drop for StreamLease {
    fn drop(&mut self) {
        let registry = &self.registry;
        if let Ok(mut entries) = registry.entries.try_lock() {
            entries.remove(&self.id);
        } else {
            registry.defer(Control::Forget(self.id));
        }
        if registry.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            registry.idle.notify_waiters();
        }
    }
}

pub(crate) struct MuxCoolCloser {
    id: u16,
    writer: mpsc::Sender<QueuedFrame>,
    sent: AtomicBool,
    carrier: CancellationToken,
    lease: Arc<StreamLease>,
}

impl MuxCoolCloser {
    pub(super) fn new(
        id: u16,
        writer: mpsc::Sender<QueuedFrame>,
        carrier: CancellationToken,
        lease: Arc<StreamLease>,
    ) -> Self {
        Self {
            id,
            writer,
            sent: AtomicBool::new(false),
            carrier,
            lease,
        }
    }

    fn try_end(&self) -> io::Result<()> {
        if self.sent.load(Ordering::Acquire) {
            return Ok(());
        }
        let permit = self.writer.try_reserve().map_err(|e| match e {
            mpsc::error::TrySendError::Full(()) => io::ErrorKind::WouldBlock,
            mpsc::error::TrySendError::Closed(()) => io::ErrorKind::BrokenPipe,
        })?;
        self.commit(permit);
        Ok(())
    }

    pub(super) fn emit_end(&self) {
        if let Err(error) = self.try_end()
            && error.kind() == io::ErrorKind::WouldBlock
            && !self.sent.swap(true, Ordering::AcqRel)
        {
            self.lease.registry.defer(Control::End(self.id));
        }
    }

    fn commit(&self, permit: mpsc::Permit<'_, QueuedFrame>) {
        if !self.sent.swap(true, Ordering::AcqRel) {
            permit.send(mux_end_msg(self.id).into());
        }
    }

    pub(super) async fn finish_end(&self) -> io::Result<()> {
        if !self.sent.load(Ordering::Acquire) {
            let permit = tokio::select! {
                biased;
                () = self.carrier.cancelled() => return Err(io::ErrorKind::Interrupted.into()),
                permit = self.writer.reserve() => permit.map_err(|_| io::ErrorKind::BrokenPipe)?,
            };
            self.commit(permit);
        }
        Ok(())
    }

    pub(super) async fn send(&self, msg: MuxWireMsg, caller: &CancellationToken) -> io::Result<()> {
        if self.sent.load(Ordering::Acquire) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        tokio::select! {
            biased;
            () = caller.cancelled() => Err(io::ErrorKind::Interrupted.into()),
            () = self.carrier.cancelled() => Err(io::ErrorKind::BrokenPipe.into()),
            outcome = self.writer.send(msg.into()) => outcome.map_err(|_| io::ErrorKind::BrokenPipe.into()),
        }
    }

    #[cfg(feature = "udp-relay")]
    pub(super) async fn send_datagram(
        &self,
        caller: &CancellationToken,
        message: impl FnOnce() -> MuxWireMsg,
    ) -> Result<(), super::UdpDispatchError> {
        if self.sent.load(Ordering::Acquire) || self.carrier.is_cancelled() {
            return Err(super::UdpDispatchError::Io(io::ErrorKind::BrokenPipe));
        }
        let commit =
            super::super::datagram::submit(&self.writer, caller, |completion| QueuedFrame {
                message: message(),
                completion: Some(completion),
            });
        tokio::select! {
            biased;
            result = commit => result,
            () = self.carrier.cancelled() => Err(super::UdpDispatchError::Dispatch(crate::TcpDispatchError::Cancelled)),
        }
    }
}
