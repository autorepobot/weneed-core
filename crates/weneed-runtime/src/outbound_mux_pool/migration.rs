// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Per-generation XUDP associations. Borrowers may rebind a reply channel,
//! but only the owning native host can close admission and join the tasks.

use std::any::Any;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use weneed_protocols::connection_policy::AdmittedPolicyWatch;
use weneed_protocols::hooks::XudpMigrationTableHandle;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::Destination;

use super::MuxWireMsg;

type Key = (Box<str>, [u8; 16], [u8; 8]);
type Target = (u16, mpsc::Sender<MuxWireMsg>);

/// The writer and its admission move together on a `GlobalID` handoff. A
/// blocked delivery may retain the sender but must not pin the old carrier.
pub(super) struct Reply {
    pub(super) target: Target,
    pub(super) _lease: weneed_stream_transport::mux_activity::MuxLease,
}

pub(super) struct Session {
    pub(super) uplink: mpsc::Sender<(Destination, Vec<u8>)>,
    replies: watch::Sender<Reply>,
    pub(super) cancel: CancellationToken,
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
            replies: watch::channel(replies).0,
            cancel,
            policy,
        })
    }

    fn owns(&self, id: u16, writer: &mpsc::Sender<MuxWireMsg>) -> bool {
        let current = self.replies.borrow();
        current.target.0 == id && current.target.1.same_channel(writer)
    }

    fn usable(&self) -> bool {
        !self.uplink.is_closed()
            && !self.cancel.is_cancelled()
            && !self
                .policy
                .as_ref()
                .is_some_and(AdmittedPolicyWatch::is_cancelled_or_expired)
    }

    pub(super) fn current(&self) -> Target {
        self.replies.borrow().target.clone()
    }

    /// A full writer from the previous carrier must not stall a handoff or
    /// hold the generation open. Reserve capacity before consuming the packet.
    pub(super) async fn deliver(&self, message: impl FnOnce(u16) -> MuxWireMsg) {
        let mut route = self.replies.subscribe();
        loop {
            let (id, writer) = route.borrow_and_update().target.clone();
            let capacity = tokio::select! {
                biased;
                () = self.cancel.cancelled() => return,
                changed = route.changed() => {
                    if changed.is_err(){return;}
                    continue;
                }
                slot = writer.reserve() => slot,
            };
            let current = route.borrow();
            if current.target.0 != id || !current.target.1.same_channel(&writer) {
                continue;
            }
            // A detached carrier has no reader. Future datagrams can use a new writer.
            if let Ok(slot) = capacity {
                slot.send(message(id));
            }
            return;
        }
    }
}

#[derive(Default)]
struct Registry {
    sessions: HashMap<Key, Arc<Session>>,
    workers: JoinSet<()>,
    closed: bool,
    failed: bool,
}

#[derive(Default)]
pub(crate) struct MigrationOwner {
    registry: Arc<Mutex<Registry>>,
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
        let mut retired = self.stop();
        let drain = async {
            while let Some(done) = retired.workers.join_next().await {
                retired.failed |= done.is_err();
            }
        };
        if tokio::time::timeout(budget, drain).await.is_err() {
            retired.failed = true;
            retired.workers.abort_all();
            while retired.workers.join_next().await.is_some() {}
        }
        !retired.failed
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
    prepare: impl FnOnce(Reply) -> Option<(Arc<Session>, F)>,
) -> Option<Arc<Session>> {
    let registry = registry(handle)?;
    let mut state = registry
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if state.closed {
        return None;
    }
    while let Some(done) = state.workers.try_join_next() {
        state.failed |= done.is_err();
    }
    if let Some(session) = state.sessions.get(&key).filter(|session| session.usable()) {
        session.replies.send_replace(route);
        return Some(Arc::clone(session));
    }
    let (session, work) = prepare(route)?;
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
    });
    Some(session)
}

pub(super) fn disconnect(
    handle: &Arc<dyn XudpMigrationTableHandle>,
    key: &Key,
    id: u16,
    writer: &mpsc::Sender<MuxWireMsg>,
) {
    let Some(registry) = registry(handle) else {
        return;
    };
    let removed = {
        let mut state = registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !state
            .sessions
            .get(key)
            .is_some_and(|session| session.owns(id, writer))
        {
            return;
        }
        state.sessions.remove(key)
    };
    if let Some(session) = removed {
        session.cancel.cancel();
    }
}

#[cfg(test)]
mod tests;
