// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A destination is charged once across overlapping first uploads. Each
//! attempt may withdraw only its own reservation, never a submitted target.

use super::{LogicalDestKey, LogicalHostKey, ServerUdpOutboundKind, ServerUdpRoutePlan};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use weneed_platform_net::connection_budget::{
    CoreResourceBudgets, UdpDestKey, UdpDestinationTracker,
};

#[derive(Clone)]
pub(crate) struct Destinations(Arc<Mutex<State>>);

impl ServerUdpRoutePlan {
    pub(crate) fn wire_target(&self) -> LogicalDestKey {
        match &self.outbound_kind {
            ServerUdpOutboundKind::Direct { real_remote, .. } => LogicalDestKey {
                host: LogicalHostKey::Ip(real_remote.ip().to_canonical()),
                port: real_remote.port(),
            },
            _ => LogicalDestKey::from_destination(&self.effective_target),
        }
    }
}

#[cfg(feature = "udp-relay")]
impl LogicalDestKey {
    pub(crate) fn destination_charge(&self) -> UdpDestKey {
        match &self.host {
            LogicalHostKey::Ip(ip) => UdpDestKey::from_ip(*ip, self.port),
            LogicalHostKey::Domain(name) => UdpDestKey::from_domain(name, self.port),
        }
    }
}

struct State {
    active: UdpDestinationTracker,
    pending: HashMap<UdpDestKey, usize>,
}

struct Pending {
    owner: Arc<Mutex<State>>,
    key: UdpDestKey,
}

#[derive(Default)]
#[must_use]
pub(crate) struct Admission(Option<Pending>);

impl Destinations {
    pub(crate) fn new(limits: Option<Arc<CoreResourceBudgets>>) -> Self {
        Self(Arc::new(Mutex::new(State {
            active: UdpDestinationTracker::new(limits),
            pending: HashMap::new(),
        })))
    }

    pub(crate) fn begin(&self, key: UdpDestKey) -> Option<Admission> {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = state.pending.get_mut(&key) {
            *count = count.checked_add(1)?;
        } else if state.active.contains(&key) {
            return Some(Admission(None));
        } else {
            if !state.active.allow_or_insert(key.clone()) {
                return None;
            }
            if !state.active.contains(&key) {
                // The unlimited tracker bounds its remembered set.
                return Some(Admission(None));
            }
            state.pending.insert(key.clone(), 1);
        }
        Some(Admission(Some(Pending {
            owner: Arc::clone(&self.0),
            key,
        })))
    }
}

impl Admission {
    pub(crate) fn pending(&self) -> bool {
        self.0.is_some()
    }

    pub(crate) fn commit(mut self) {
        if let Some(entry) = self.0.take() {
            entry
                .owner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .pending
                .remove(&entry.key);
        }
    }
}

impl Drop for Admission {
    fn drop(&mut self) {
        let Some(entry) = self.0.take() else { return };
        let mut state = entry
            .owner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // A sibling may already have permanently admitted this destination.
        if let Some(count) = state.pending.get_mut(&entry.key) {
            *count -= 1;
            if *count == 0 {
                state.pending.remove(&entry.key);
                state.active.remove(&entry.key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(id: u8) -> UdpDestKey {
        UdpDestKey::from_ip([192, 0, 2, id].into(), 3030)
    }

    #[test]
    fn the_last_refusal_releases_only_a_never_admitted_target() {
        for success in [false, true] {
            let limits = CoreResourceBudgets::from_limits(weneed_config_adapter::GeneralLimits {
                max_udp_destinations_per_session: 1,
                ..Default::default()
            });
            let ledger = Destinations::new(Some(limits));
            let pending = ledger.begin(address(1)).expect("first");
            let other = ledger.begin(address(1)).expect("same destination");
            if success {
                other.commit();
            } else {
                drop(other);
            }
            assert!(ledger.begin(address(2)).is_none());
            drop(pending);
            assert_eq!(ledger.begin(address(2)).is_some(), !success);
        }
    }
}
