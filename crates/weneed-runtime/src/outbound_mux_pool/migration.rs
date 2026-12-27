// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Per-generation XUDP associations. Borrowers may rebind a reply channel,
//! but only the owning native host can close admission and join the tasks.

use std::any::Any;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use weneed_protocols::connection_policy::AdmittedPolicyWatch;
use weneed_protocols::hooks::XudpMigrationTableHandle;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::Destination;

use super::MuxWireMsg;
use super::server_outbox::EndQueue;
use super::udp_drivers::UdpDrivers;

type Key = (Box<str>, [u8; 16], [u8; 8]);
pub(super) type Reply = (u16, mpsc::Sender<MuxWireMsg>, EndQueue);
type Packet = (Destination, Vec<u8>);
mod ingress;
pub(super) use ingress::Binding;

pub(super) struct Session {
    uplink: mpsc::Sender<Packet>,
    gate: ingress::Gate,
    replies: watch::Sender<Reply>,
    pub(super) cancel: CancellationToken,
    pub(super) finishing: CancellationToken,
    policy: Option<AdmittedPolicyWatch>,
}

impl Session {
    pub(super) fn new(
        uplink: mpsc::Sender<(Destination, Vec<u8>)>,
        replies: Reply,
        cancel: CancellationToken,
        policy: Option<AdmittedPolicyWatch>,
    ) -> Arc<Self> {
        Arc::new(Self {
            uplink,
            gate: ingress::Gate::default(),
            replies: watch::channel(replies).0,
            cancel,
            finishing: CancellationToken::new(),
            policy,
        })
    }

    fn owns(&self, id: u16, writer: &mpsc::Sender<MuxWireMsg>) -> bool {
        let current = self.replies.borrow();
        current.0 == id && current.1.same_channel(writer)
    }

    fn usable(&self) -> bool {
        !self.uplink.is_closed()
            && !self.cancel.is_cancelled()
            && !self
                .policy
                .as_ref()
                .is_some_and(AdmittedPolicyWatch::is_cancelled_or_expired)
    }

    pub(super) fn current(&self) -> Reply {
        self.replies.borrow().clone()
    }

    /// A full writer from the previous carrier must not stall a handoff or
    /// hold the generation open. Reserve capacity before consuming the packet.
    pub(super) async fn deliver(&self, message: impl FnOnce(u16) -> MuxWireMsg) {
        let mut route = self.replies.subscribe();
        loop {
            let (id, writer, _ends) = route.borrow_and_update().clone();
            let capacity = tokio::select! {
                biased;
                () = self.cancel.cancelled() => return,
                () = self.finishing.cancelled() => return,
                changed = route.changed() => {
                    if changed.is_err(){return;}
                    continue;
                }
                slot = writer.reserve() => slot,
            };
            let current = route.borrow();
            if current.has_changed() || current.0 != id || !current.1.same_channel(&writer) {
                continue;
            }
            // A detached carrier has no reader. Future datagrams can use a new writer.
            if let Ok(slot) = capacity
                && !self.finishing.is_cancelled()
                && !self.cancel.is_cancelled()
            {
                slot.send(message(id));
            }
            return;
        }
    }
}

#[derive(Default)]
struct Registry {
    sessions: HashMap<Key, Arc<Session>>,
    workers: UdpDrivers,
    closed: bool,
}

#[derive(Default)]
pub(crate) struct MigrationOwner {
    registry: Arc<Mutex<Registry>>,
    retiring: Option<UdpDrivers>,
}

struct Borrowed(Weak<Mutex<Registry>>);
impl XudpMigrationTableHandle for Borrowed {
    fn as_any(&self) -> &(dyn Any + Send + Sync) {
        self
    }
}

impl MigrationOwner {
    pub(crate) fn handle(&self) -> Arc<dyn XudpMigrationTableHandle> {
        Arc::new(Borrowed(Arc::downgrade(&self.registry)))
    }

    fn stop(&self) -> Registry {
        let mut retired = {
            let mut guard = self
                .registry
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::replace(
                &mut *guard,
                Registry {
                    closed: true,
                    ..Registry::default()
                },
            )
        };
        for (_, session) in retired.sessions.drain() {
            session.cancel.cancel();
        }
        retired
    }

    pub(crate) async fn shutdown(&mut self, budget: Duration) -> bool {
        let now = std::time::Instant::now();
        let deadline = now.checked_add(budget).unwrap_or(now);
        if self.retiring.is_none() {
            self.retiring = Some(self.stop().workers);
        }
        // Keep the set on this owner when the caller drops its future or
        // when an aborted task still needs a poll on another runtime.
        let Some(workers) = self.retiring.as_mut() else {
            return false;
        };
        workers.join(deadline).await
    }
}

impl Drop for MigrationOwner {
    fn drop(&mut self) {
        // Startup rollback. Dropping the detached job set aborts any survivors.
        drop(self.stop());
    }
}

fn registry(handle: &Arc<dyn XudpMigrationTableHandle>) -> Option<Arc<Mutex<Registry>>> {
    handle.as_any().downcast_ref::<Borrowed>()?.0.upgrade()
}

struct Registration {
    owner: Weak<Mutex<Registry>>,
    key: Key,
    session: Arc<Session>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.session.cancel.cancel();
        let Some(registry) = self.owner.upgrade() else {
            return;
        };
        let mut state = registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state
            .sessions
            .get(&self.key)
            .is_some_and(|active| Arc::ptr_eq(active, &self.session))
        {
            state.sessions.remove(&self.key);
        }
    }
}

/// No task is published outside the lock protecting admission. The factory
/// only checks local permits and constructs an unpolled future.
pub(super) fn attach<F: Future<Output = ()> + Send + 'static>(
    handle: &Arc<dyn XudpMigrationTableHandle>,
    key: Key,
    route: Reply,
    first: Option<Packet>,
    prepare: impl FnOnce(Reply) -> Option<(Arc<Session>, F)>,
) -> Option<(Arc<Session>, Binding)> {
    let registry = registry(handle)?;
    let mut state = registry
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if state.closed {
        return None;
    }
    if let Some(session) = state.sessions.get(&key).filter(|session| session.usable()) {
        let binding = session.bind(Some(route), first)?;
        return Some((Arc::clone(session), binding));
    }
    let (session, work) = prepare(route)?;
    let binding = session.bind(None, first)?;
    if let Some(old) = state.sessions.insert(key.clone(), Arc::clone(&session)) {
        old.cancel.cancel();
    }
    let active = Arc::clone(&session);
    let owner = Arc::downgrade(&registry);
    state.workers.spawn(async move {
        let _registration = Registration {
            owner,
            key,
            session: active,
        };
        work.await;
        Ok(())
    });
    Some((session, binding))
}

pub(super) fn disconnect(
    handle: &Arc<dyn XudpMigrationTableHandle>,
    key: &Key,
    id: u16,
    writer: &mpsc::Sender<MuxWireMsg>,
    binding: &Binding,
    terminal: Option<(Destination, Vec<u8>)>,
) {
    let Some(registry) = registry(handle) else {
        return;
    };
    let mut state = registry
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // Complete revocation and register the terminal before another NEW
    // can claim this GlobalID, even when the last frame has no DATA.
    if let Some(session) = state.sessions.get(key)
        && session.owns(id, writer)
        && binding.finish(session, terminal)
    {
        state.sessions.remove(key);
    }
}

#[cfg(test)]
mod ingress_tests;
#[cfg(test)]
mod tests;
