// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Only the ingress supervisor changes the routing index. Workers report
//! their last unsubmitted use before a later selection can rely on it.
use super::super::udp_route::UploadPath;
use crate::udp_hooks::{UdpDispatchError, UdpIngressDecision, UdpIngressTable};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::Notify;

type Key = (u64, SocketAddr);

#[derive(Default)]
struct Index {
    pending: HashMap<Key, usize>,
    withdrawn: Vec<Key>,
}

#[derive(Default)]
struct Feedback {
    index: Mutex<Index>,
    changed: Notify,
}

impl Feedback {
    fn lock(&self) -> MutexGuard<'_, Index> {
        self.index
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[derive(Default)]
pub(super) struct Claims(Arc<Feedback>);

impl Claims {
    pub(super) async fn changed(&self) {
        self.0.changed.notified().await;
    }

    pub(super) fn drain(&self, routes: &mut UdpIngressTable) {
        Self::withdraw(self.0.lock(), routes);
    }

    fn withdraw(mut index: MutexGuard<'_, Index>, routes: &mut UdpIngressTable) {
        let withdrawn = std::mem::take(&mut index.withdrawn);
        drop(index);
        for (id, address) in withdrawn {
            routes.withdraw_binding(id, address);
        }
    }

    pub(super) fn existing(
        &self,
        routes: &mut UdpIngressTable,
        selected: &mut UdpIngressDecision,
    ) -> Result<Option<(u64, Claim)>, UdpDispatchError> {
        let mut index = self.0.lock();
        // Resolution may have yielded to a writer settling another packet.
        // Inspect route caches and alias leases outside the feedback lock.
        // No new offers can arrive while this supervisor makes its choice.
        while !index.withdrawn.is_empty() {
            Self::withdraw(index, routes);
            routes.reconsider(selected);
            index = self.0.lock();
        }
        let Some(id) = selected.owner else {
            return Ok(None);
        };
        let destination = selected.original();
        let key = (id, destination);
        if let Some(count) = index.pending.get_mut(&key) {
            *count = count
                .checked_add(1)
                .ok_or(UdpDispatchError::MappingCapacity)?;
        } else if routes.contains_binding(id, destination) {
            return Ok(Some((id, Claim::default())));
        } else {
            index.pending.insert(key, 1);
        }
        Ok(Some((id, self.receipt(key))))
    }

    pub(super) fn first(&self, id: u64, selected: &UdpIngressDecision) -> Claim {
        let key = (id, selected.original());
        self.0.lock().pending.insert(key, 1);
        self.receipt(key)
    }

    fn receipt(&self, key: Key) -> Claim {
        Claim(Some(Attempt {
            owner: Arc::clone(&self.0),
            key,
            submitted: false,
        }))
    }
}

#[derive(Default)]
pub(super) struct Claim(Option<Attempt>);

impl Claim {
    pub(super) fn started(&mut self) {
        if let Some(attempt) = &mut self.0 {
            attempt.submitted = true;
        }
    }

    pub(super) fn finish(mut self, result: &Result<(), UdpDispatchError>) {
        if let Some(attempt) = &mut self.0
            && result
                .as_ref()
                .is_err_and(|error| UploadPath::FullCone.not_sent(error))
        {
            attempt.submitted = false;
        }
    }
}

struct Attempt {
    owner: Arc<Feedback>,
    key: Key,
    submitted: bool,
}

impl Drop for Attempt {
    fn drop(&mut self) {
        let mut index = self.owner.lock();
        let Some(count) = index.pending.get_mut(&self.key) else {
            return;
        };
        if self.submitted {
            // One potentially successful upload pins all siblings' ownership.
            index.pending.remove(&self.key);
        } else if *count > 1 {
            *count -= 1;
        } else {
            index.pending.remove(&self.key);
            index.withdrawn.push(self.key);
            drop(index);
            self.owner.changed.notify_one();
        }
    }
}
