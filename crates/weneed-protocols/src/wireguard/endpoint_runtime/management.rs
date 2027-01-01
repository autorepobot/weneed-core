// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A device command owns the right to publish after its caller stops waiting.
use super::peers_helpers::peer_plan_to_spec;
use super::types::{LivePeerEntry, WireguardEndpointRuntime};
use crate::wireguard::device::management::{Edit, PeerEditor};
use crate::wireguard::{WgDeviceHandle, WgPeerSpec};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{OwnedRwLockReadGuard, OwnedRwLockWriteGuard, oneshot};
use weneed_config_adapter::WireguardPeerPlan;

pub use crate::wireguard::device::management::PeerCommandError;

pub(crate) const RECEIPT_TIMEOUT: Duration = Duration::from_secs(5);

/// Edits are exclusive from validation through the table change. Kicks may be
/// queued together because the device already serializes their execution.
enum Access {
    Mutation { _guard: OwnedRwLockWriteGuard<()> },
    Kick { _guard: OwnedRwLockReadGuard<()> },
}

pub(crate) struct PeerEditSlot {
    runtime: Arc<WireguardEndpointRuntime>,
    handle: WgDeviceHandle,
    _access: Access,
}

enum Change {
    Add(WireguardPeerPlan, WgPeerSpec),
    Patch(WireguardPeerPlan, WgPeerSpec, bool),
    Remove(Box<str>),
    Kick(Box<str>),
}

pub(crate) struct PreparedPeerEdit {
    slot: PeerEditSlot,
    change: Change,
}

pub(crate) struct PeerReceipt<T>(oneshot::Receiver<Result<T, PeerCommandError>>);

impl<T> PeerReceipt<T> {
    pub(crate) async fn wait(self, timeout: Duration) -> Result<T, PeerCommandError> {
        match tokio::time::timeout(timeout, self.0).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(PeerCommandError::ReceiptLost),
            Err(_) => Err(PeerCommandError::TimedOut),
        }
    }
}

impl WireguardEndpointRuntime {
    pub(crate) fn reserve_edit(self: &Arc<Self>) -> Result<PeerEditSlot, PeerCommandError> {
        let guard = Arc::clone(&self.edit_gate)
            .try_write_owned()
            .map_err(|_| PeerCommandError::Busy)?;
        self.edit_slot(Access::Mutation { _guard: guard })
    }

    fn kick_slot(self: &Arc<Self>) -> Result<PeerEditSlot, PeerCommandError> {
        let guard = Arc::clone(&self.edit_gate)
            .try_read_owned()
            .map_err(|_| PeerCommandError::Busy)?;
        self.edit_slot(Access::Kick { _guard: guard })
    }

    fn edit_slot(self: &Arc<Self>, access: Access) -> Result<PeerEditSlot, PeerCommandError> {
        let handle = self
            .device_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .ok_or(PeerCommandError::Unavailable)?;
        Ok(PeerEditSlot {
            runtime: Arc::clone(self),
            handle,
            _access: access,
        })
    }

    pub async fn add_live_peer(
        self: &Arc<Self>,
        peer: WireguardPeerPlan,
    ) -> Result<(), PeerCommandError> {
        self.reserve_edit()?.add(peer)?.run().await.map(|_| ())
    }

    pub async fn patch_live_peer(
        self: &Arc<Self>,
        account_id: &str,
        peer: WireguardPeerPlan,
        revoke: bool,
    ) -> Result<usize, PeerCommandError> {
        self.reserve_edit()?
            .patch(account_id, peer, revoke)?
            .run()
            .await
    }

    pub async fn remove_live_peer(self: &Arc<Self>, id: &str) -> Result<usize, PeerCommandError> {
        self.reserve_edit()?.remove(id).run().await
    }

    pub async fn kick_live_peer(self: &Arc<Self>, id: &str) -> Result<usize, PeerCommandError> {
        self.kick_slot()?.kick(id).run().await
    }

    pub(crate) fn prepare_peer_kick(
        self: &Arc<Self>,
        id: &str,
    ) -> Result<(Box<str>, PreparedPeerEdit), PeerCommandError> {
        let slot = self.kick_slot()?;
        let account_id = self
            .find_peer_by_account_id(id)
            .ok_or(PeerCommandError::NotFound)?
            .account_id;
        let edit = slot.kick(&account_id);
        Ok((account_id, edit))
    }
}

impl PeerEditSlot {
    fn spec(&self, plan: &WireguardPeerPlan) -> Result<WgPeerSpec, PeerCommandError> {
        let mut spec = peer_plan_to_spec(plan).map_err(PeerCommandError::Validation)?;
        if self.runtime.plan.dial.options.detour_index.is_none()
            && let Some(addr) = spec.endpoint
        {
            spec.endpoint = Some(
                self.runtime
                    .resolve_peer_endpoint_addr(addr)
                    .map_err(|error| PeerCommandError::Validation(error.to_string()))?,
            );
        }
        Ok(spec)
    }

    pub(crate) fn add(self, peer: WireguardPeerPlan) -> Result<PreparedPeerEdit, PeerCommandError> {
        self.runtime
            .validate_add_peer(&peer)
            .map_err(PeerCommandError::Validation)?;
        let spec = self.spec(&peer)?;
        Ok(PreparedPeerEdit {
            slot: self,
            change: Change::Add(peer, spec),
        })
    }

    pub(crate) fn patch(
        self,
        id: &str,
        peer: WireguardPeerPlan,
        revoke: bool,
    ) -> Result<PreparedPeerEdit, PeerCommandError> {
        if self.runtime.plan.settings.amnezia.mutates_wire_headers() && peer.reserved != [0; 3] {
            return Err(PeerCommandError::Validation(
                "WARP reserved cannot coexist with AmneziaWG wire header mutations".into(),
            ));
        }
        {
            let live = self
                .runtime
                .peers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let current = live.by_account.get(id).ok_or(PeerCommandError::NotFound)?;
            if peer.account_id.as_ref() != id || peer.public_key != current.plan.public_key {
                return Err(PeerCommandError::Validation(
                    "WireGuard peer identity cannot change".into(),
                ));
            }
            for (other_id, entry) in &live.by_account {
                if other_id.as_ref() != id
                    && peer
                        .allowed_ips
                        .iter()
                        .any(|cidr| entry.plan.allowed_ips.contains(cidr))
                {
                    return Err(PeerCommandError::Validation(
                        "WireGuard peer allowedIps collides with another peer".into(),
                    ));
                }
            }
        }
        let spec = self.spec(&peer)?;
        Ok(PreparedPeerEdit {
            slot: self,
            change: Change::Patch(peer, spec, revoke),
        })
    }

    pub(crate) fn remove(self, id: &str) -> PreparedPeerEdit {
        PreparedPeerEdit {
            slot: self,
            change: Change::Remove(id.into()),
        }
    }

    pub(crate) fn kick(self, id: &str) -> PreparedPeerEdit {
        PreparedPeerEdit {
            slot: self,
            change: Change::Kick(id.into()),
        }
    }
}

// Keep this value intact in the command closure. On an unclaimed delivery,
// Rust drops struct fields in declaration order. The peer edit gate must be
// available before dropping the completion can notify a reentrant observer.
struct PendingEdit<A, F> {
    edit: PreparedPeerEdit,
    authorize: A,
    complete: F,
}

impl<A, F> PendingEdit<A, F> {
    fn execute<G>(self, device: &mut dyn PeerEditor)
    where
        A: FnOnce() -> Result<G, PeerCommandError>,
        F: FnOnce(Result<(G, usize), PeerCommandError>),
    {
        let result = self.edit.execute_device(device, self.authorize);
        (self.complete)(result);
    }
}

impl PreparedPeerEdit {
    async fn run(self) -> Result<usize, PeerCommandError> {
        self.submit(|| Ok(()), |(), count| count)?
            .wait(RECEIPT_TIMEOUT)
            .await
    }

    pub(crate) fn submit<T, G>(
        self,
        authorize: impl FnOnce() -> Result<G, PeerCommandError> + Send + 'static,
        publish: impl FnOnce(G, usize) -> T + Send + 'static,
    ) -> Result<PeerReceipt<T>, PeerCommandError>
    where
        T: Send + 'static,
    {
        let (tx, rx) = oneshot::channel();
        self.dispatch(authorize, || {
            move |result| {
                let result = result.map(|(authority, count)| publish(authority, count));
                if tx.send(result).is_err() {
                    // The caller may no longer be waiting for this command.
                }
            }
        })?;
        Ok(PeerReceipt(rx))
    }

    pub(crate) fn dispatch<G, F>(
        self,
        authorize: impl FnOnce() -> Result<G, PeerCommandError> + Send + 'static,
        accepted: impl FnOnce() -> F,
    ) -> Result<(), PeerCommandError>
    where
        F: FnOnce(Result<(G, usize), PeerCommandError>) + Send + 'static,
    {
        let sender = self.slot.handle.clone();
        sender.try_manage(move || {
            let pending = PendingEdit {
                edit: self,
                authorize,
                complete: accepted(),
            };
            Box::new(move |device| pending.execute(device))
        })
    }

    fn execute_device<G>(
        self,
        device: &mut dyn PeerEditor,
        authorize: impl FnOnce() -> Result<G, PeerCommandError>,
    ) -> Result<(G, usize), PeerCommandError> {
        let Self { slot, change } = self;
        let running = slot
            .runtime
            .running
            .try_lock()
            .map_err(|_| PeerCommandError::Busy)?;
        if running
            .as_ref()
            .is_some_and(|state| state.stop.is_cancelled() || state.shutdown.is_some())
            || !slot
                .runtime
                .device_handle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .is_some_and(|current| current.same_device(&slot.handle))
        {
            return Err(PeerCommandError::Unavailable);
        }
        let authority = authorize()?;
        let finish = slot.runtime.commit_edit(change, device)?;
        drop(running);
        drop(slot);
        // Re-entrant observers must never run under a device or table lock.
        Ok((authority, finish()))
    }
}

impl WireguardEndpointRuntime {
    fn commit_edit(
        &self,
        edit: Change,
        device: &mut dyn PeerEditor,
    ) -> Result<impl FnOnce() -> usize + use<>, PeerCommandError> {
        let mut live = self
            .peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut refresh = false;
        let mut policy = None;
        let applied = match edit {
            Change::Add(peer, spec) => {
                live.by_account
                    .try_reserve(1)
                    .map_err(|_| PeerCommandError::Busy)?;
                live.by_peer_id
                    .try_reserve(1)
                    .map_err(|_| PeerCommandError::Busy)?;
                let applied = device.apply(Edit::Add(spec))?;
                let entry = LivePeerEntry::new(peer, Some(applied.peer_id));
                refresh = entry.lookup_ticket().is_some();
                live.by_peer_id
                    .insert(applied.peer_id, entry.plan.account_id.clone());
                live.by_account.insert(entry.plan.account_id.clone(), entry);
                applied
            }
            Change::Patch(peer, spec, revoke) => {
                let entry = live
                    .by_account
                    .get_mut(&peer.account_id)
                    .ok_or(PeerCommandError::NotFound)?;
                let revoke = revoke || !peer.control.is_active_at(self.ntp_clock.now_unix_ms());
                let applied = device.apply(Edit::Patch { spec, revoke })?;
                *entry = LivePeerEntry::new(peer, entry.peer_id);
                refresh = entry.lookup_ticket().is_some();
                if revoke {
                    policy = Some(
                        self.policy_enforcer
                            .take_account_cancellations(&self.plan.tag, &entry.plan.account_id),
                    );
                }
                applied
            }
            Change::Remove(id) => {
                let entry = live.by_account.entry(id.clone());
                let std::collections::hash_map::Entry::Occupied(entry) = entry else {
                    return Err(PeerCommandError::NotFound);
                };
                let applied = device.apply(Edit::Remove(id))?;
                let removed = entry.remove();
                if let Some(peer_id) = removed.peer_id {
                    live.by_peer_id.remove(&peer_id);
                }
                policy = Some(
                    self.policy_enforcer
                        .take_account_cancellations(&self.plan.tag, &removed.plan.account_id),
                );
                applied
            }
            Change::Kick(id) => {
                let entry = live
                    .by_account
                    .get_mut(&id)
                    .ok_or(PeerCommandError::NotFound)?;
                let applied = device.apply(Edit::Kick(id))?;
                policy = Some(
                    self.policy_enforcer
                        .take_account_cancellations(&self.plan.tag, &entry.plan.account_id),
                );
                applied
            }
        };
        drop(live);
        let refresh = refresh.then(|| Arc::clone(&self.endpoint_refresh_notify));
        Ok(move || {
            let count = policy
                .into_iter()
                .flatten()
                .filter(|token| token.cancel_with_before_notify(|first| first))
                .count();
            applied.finish();
            if let Some(notify) = refresh {
                notify.notify_one();
            }
            count
        })
    }
}
