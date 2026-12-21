// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One admission and one terminal credit per logical portal stream.
//! Reserve both before publication, so cancellation never leaves a half-open
//! ledger entry and even a saturated writer can enqueue the final frame.

use super::super::ledger::WorkerPoolLedger;
use super::super::wire::{
    CONTROL_SESSION_ID, ControlState, MUX_OPT_DATA, MuxFrame, MuxStatus, MuxTarget,
    encode_control_message,
};
use super::payload::end_frame;
use super::runtime::DrainSignal;
use super::streams::SUBSTREAM_CHANNEL_CAP;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use weneed_reality_server_flight::CancellationToken;

/// Reserve the control stream's drain and end before publishing the worker.
pub(super) struct ControlFrames {
    drain: mpsc::OwnedPermit<MuxFrame>,
    end: mpsc::OwnedPermit<MuxFrame>,
    payload: Vec<u8>,
}

impl ControlFrames {
    pub(super) fn initialize(writer: &mpsc::Sender<MuxFrame>) -> std::io::Result<Self> {
        let payload = encode_control_message(ControlState::Drain).map_err(std::io::Error::other)?;
        let active = encode_control_message(ControlState::Active).map_err(std::io::Error::other)?;
        let reserve = || {
            writer
                .clone()
                .try_reserve_owned()
                .map_err(|_| std::io::Error::other("reverse control capacity unavailable"))
        };
        let drain = reserve()?;
        let end = reserve()?;
        writer
            .try_send(MuxFrame {
                session_id: CONTROL_SESSION_ID,
                status: MuxStatus::New,
                opt: MUX_OPT_DATA,
                target: Some(MuxTarget::reverse_control()),
                endpoints: None,
                payload: Some(active),
            })
            .map_err(|_| std::io::Error::other("reverse control writer unavailable"))?;
        Ok(Self {
            drain,
            end,
            payload,
        })
    }

    pub(super) fn send(self) {
        self.drain.send(MuxFrame {
            session_id: CONTROL_SESSION_ID,
            status: MuxStatus::Keep,
            opt: MUX_OPT_DATA,
            target: None,
            endpoints: None,
            payload: Some(self.payload),
        });
        self.end.send(MuxFrame {
            session_id: CONTROL_SESSION_ID,
            status: MuxStatus::End,
            opt: 0,
            target: None,
            endpoints: None,
            payload: None,
        });
    }
}

struct Entry {
    sender: mpsc::Sender<Vec<u8>>,
    terminal: mpsc::OwnedPermit<MuxFrame>,
    closed: CancellationToken,
}

pub(super) struct Substreams {
    worker: u64,
    ledger: Arc<Mutex<WorkerPoolLedger>>,
    drain: Arc<DrainSignal>,
    pair_payload_cap: Option<usize>,
    entries: Mutex<HashMap<u16, Entry>>,
    opening: tokio::sync::Mutex<()>,
}

pub(super) struct Slots {
    pub opening: mpsc::OwnedPermit<MuxFrame>,
    terminal: mpsc::OwnedPermit<MuxFrame>,
}

pub(super) struct Opened {
    pub id: u16,
    pub receiver: mpsc::Receiver<Vec<u8>>,
    pub writer: mpsc::Sender<MuxFrame>,
    pub closer: SubstreamCloser,
    pub pair_payload_cap: Option<usize>,
}

impl Substreams {
    pub(super) fn new(
        worker: u64,
        ledger: Arc<Mutex<WorkerPoolLedger>>,
        drain: Arc<DrainSignal>,
        pair_payload_cap: Option<usize>,
    ) -> Self {
        Self {
            worker,
            ledger,
            drain,
            pair_payload_cap,
            entries: Mutex::default(),
            opening: tokio::sync::Mutex::new(()),
        }
    }

    pub(super) async fn reserve(&self, writer: &mpsc::Sender<MuxFrame>) -> Option<Slots> {
        // At most one opener per physical connection can hold half of a pair
        // while waiting on the writer. Other workers and payload IO are independent.
        let _opening = self.opening.lock().await;
        let opening = writer.clone().reserve_owned().await.ok()?;
        let terminal = writer.clone().reserve_owned().await.ok()?;
        Some(Slots { opening, terminal })
    }

    /// Called under the worker ledger lock. The worker owns at most 256
    /// sequential stream IDs and never reuses an ID after closure.
    pub(super) fn publish(self: &Arc<Self>, slots: Slots, frame: MuxFrame) -> Opened {
        let id = frame.session_id;
        let closed = CancellationToken::new();
        let (sender, receiver) = mpsc::channel(SUBSTREAM_CHANNEL_CAP);
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                id,
                Entry {
                    sender,
                    terminal: slots.terminal,
                    closed: closed.clone(),
                },
            );
        let writer = slots.opening.send(frame);
        Opened {
            id,
            receiver,
            writer,
            closer: SubstreamCloser {
                table: Arc::clone(self),
                id,
                closed,
            },
            pair_payload_cap: self.pair_payload_cap,
        }
    }

    pub(super) fn sender(&self, id: u16) -> Option<mpsc::Sender<Vec<u8>>> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&id)
            .map(|s| s.sender.clone())
    }

    pub(super) fn reject_unknown(&self, id: u16, slot: mpsc::Permit<'_, MuxFrame>) {
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if id != CONTROL_SESSION_ID && !entries.contains_key(&id) {
            slot.send(end_frame(id, super::super::wire::MUX_OPT_ERROR));
        }
    }

    pub(super) fn finish(&self, id: u16, local: bool) {
        let entry = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&id);
        let Some(entry) = entry else { return };
        entry.closed.cancel();
        if local {
            entry.terminal.send(end_frame(id, 0));
        }
        let idle = self
            .ledger
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .substream_ended(self.worker);
        if idle {
            self.drain.notify_waiters();
        }
        drop(entry.sender);
    }

    /// The worker itself is leaving the ledger, so it owns the final count.
    pub(super) fn disconnect(&self) {
        let entries = std::mem::take(
            &mut *self
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for entry in entries.into_values() {
            entry.closed.cancel();
        }
    }
}

pub(super) struct SubstreamCloser {
    table: Arc<Substreams>,
    id: u16,
    closed: CancellationToken,
}

impl SubstreamCloser {
    /// Reserve before locking the table, then linearize publication with
    /// removal. END must never make its released slot usable by a stale writer.
    pub(super) async fn send<T>(
        &self,
        writer: &mpsc::Sender<MuxFrame>,
        cancel: &CancellationToken,
        commit: impl FnOnce(mpsc::OwnedPermit<MuxFrame>) -> T + Send,
    ) -> std::io::Result<T> {
        use std::io::ErrorKind;
        let slot = match writer.clone().try_reserve_owned() {
            Ok(slot) => slot,
            Err(mpsc::error::TrySendError::Closed(_)) => return Err(ErrorKind::BrokenPipe.into()),
            Err(mpsc::error::TrySendError::Full(tx)) => tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(ErrorKind::Interrupted.into()),
                () = self.closed.cancelled() => return Err(ErrorKind::BrokenPipe.into()),
                slot = tx.reserve_owned() => slot.map_err(|_| ErrorKind::BrokenPipe)?,
            },
        };
        let entries = self
            .table
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if cancel.is_cancelled() {
            return Err(ErrorKind::Interrupted.into());
        }
        if !entries.contains_key(&self.id) || writer.is_closed() {
            return Err(ErrorKind::BrokenPipe.into());
        }
        Ok(commit(slot))
    }

    pub(super) fn emit_end(&self) {
        self.table.finish(self.id, true);
    }
}

impl Drop for SubstreamCloser {
    fn drop(&mut self) {
        self.emit_end();
    }
}
