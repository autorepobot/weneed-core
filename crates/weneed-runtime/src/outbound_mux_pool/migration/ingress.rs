// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A KEEP may publish only under its current attachment. Readiness, the first
//! packet, handoff and END use one gate. A retired carrier holds no new route.

use super::{Packet, Reply, Session};
use crate::outbound_mux_pool::MUX_DRAIN_LIMIT;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use tokio::time::Instant;

#[derive(Default)]
struct State {
    owner: Option<Arc<()>>,
    // Keep the current carrier active until handoff or the terminal
    // transfer. A stale binding alone must never prolong its old carrier.
    lease: Option<weneed_stream_transport::mux_activity::MuxLease>,
    closing: Option<Closing>,
    refused: bool,
}

struct Closing {
    deadline: Instant,
    tail: Option<Packet>,
}

#[derive(Default)]
pub(super) struct Gate(Mutex<State>);

impl Gate {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

pub(in crate::outbound_mux_pool) struct Binding {
    session: Weak<Session>,
    owner: Arc<()>,
    local: bool,
}

impl Binding {
    fn owns(&self, state: &State) -> bool {
        state
            .owner
            .as_ref()
            .is_some_and(|active| Arc::ptr_eq(active, &self.owner))
    }

    pub(in crate::outbound_mux_pool) fn active(&self) -> bool {
        self.session
            .upgrade()
            .is_some_and(|session| !session.uplink.is_closed() && self.owns(&session.gate.lock()))
    }

    /// Never leave a capacity waiter behind an old route or block the
    /// reader from reaching END. An overflow is visible on the terminal.
    pub(in crate::outbound_mux_pool) fn submit(&self, packet: Packet) {
        let Some(session) = self.session.upgrade() else {
            return;
        };
        let mut state = session.gate.lock();
        if self.owns(&state) && (!session.usable() || session.uplink.try_send(packet).is_err()) {
            state.refused = true;
        }
    }

    pub(in crate::outbound_mux_pool) fn finish_local(&self, tail: Option<Packet>) {
        if self.local
            && let Some(session) = self.session.upgrade()
        {
            self.finish(&session, tail);
        }
    }

    pub(super) fn finish(&self, session: &Session, tail: Option<Packet>) -> bool {
        let mut state = session.gate.lock();
        if !self.owns(&state) {
            return false;
        }
        session.seal(&mut state, tail);
        session.finishing.cancel();
        true
    }
}

impl Drop for Binding {
    fn drop(&mut self) {
        // Local carrier EOF closes the upload. A global association survives
        // loss of its carrier until a handoff, explicit END or owner shutdown.
        self.finish_local(None);
    }
}

impl Session {
    fn seal(&self, state: &mut State, tail: Option<Packet>) {
        let deadline = Instant::now() + MUX_DRAIN_LIMIT;
        let (id, _writer, ends) = self.current();
        ends.begin_drain(id, deadline);
        state.closing = Some(Closing { deadline, tail });
        state.owner = None;
    }

    pub(in crate::outbound_mux_pool) fn bind_local(
        self: &Arc<Self>,
        first: Option<Packet>,
    ) -> Option<Binding> {
        let mut binding = self.bind(None, first)?;
        binding.local = true;
        Some(binding)
    }

    /// Registry then gate then reply route. No lock survives an await.
    /// A failed admission leaves the previous carrier completely intact.
    pub(super) fn bind(
        self: &Arc<Self>,
        route: Option<Reply>,
        first: Option<Packet>,
    ) -> Option<Binding> {
        let mut state = self.gate.lock();
        if !self.usable() || state.closing.is_some() {
            return None;
        }
        let slot = if first.is_some() {
            Some(self.uplink.try_reserve().ok()?)
        } else {
            None
        };
        let lease = match &route {
            Some((_, _, ends)) => ends.acquire()?,
            None => self.replies.borrow().2.acquire()?,
        };
        let owner = Arc::new(());
        if let Some(route) = route {
            self.replies.send_replace(route);
        }
        state.owner = Some(owner.clone());
        state.lease = Some(lease);
        if let (Some(slot), Some(packet)) = (slot, first) {
            slot.send(packet);
        }
        Some(Binding {
            session: Arc::downgrade(self),
            owner,
            local: false,
        })
    }

    pub(in crate::outbound_mux_pool) fn drain_deadline(&self) -> Option<Instant> {
        self.gate
            .lock()
            .closing
            .as_ref()
            .map(|closing| closing.deadline)
    }

    pub(in crate::outbound_mux_pool) fn take_terminal(&self) -> Option<Packet> {
        self.gate.lock().closing.as_mut()?.tail.take()
    }

    pub(in crate::outbound_mux_pool) fn stop_upload(&self) -> bool {
        let mut state = self.gate.lock();
        if state.closing.is_none() {
            // A policy or idle close must reserve the SID before it ceases
            // to be visible to the carrier's admission check.
            self.seal(&mut state, None);
        }
        self.cancel.cancel();
        !state.refused
    }
}
