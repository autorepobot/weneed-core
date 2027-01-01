// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Only reassigning a previously used synthetic address separates a target
//! from its original association. Ordinary IPs and distinct, current names
//! keep their common mapping. No additional DNS query is performed.

use crate::udp_hooks::{UdpDispatchError, UdpDispatcher, UdpTargetLease};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};
use weneed_routing_core::{Destination, Host};

#[derive(Clone)]
struct Allocation {
    generation: u64,
    lease: Arc<UdpTargetLease>,
}

#[derive(Default)]
pub(super) struct Aliases {
    observed: OnceLock<Mutex<HashMap<IpAddr, Allocation>>>,
}

impl Aliases {
    fn known(&self, address: IpAddr) -> Option<Allocation> {
        self.observed
            .get()?
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&address)
            .cloned()
    }

    pub(super) fn generation(
        &self,
        dispatcher: &dyn UdpDispatcher,
        original: &Destination,
    ) -> Result<u64, UdpDispatchError> {
        let Host::Ip(ip) = original.host() else {
            return Ok(0);
        };
        let address = ip.to_canonical();
        if let Some(active) = self.known(address)
            && active.lease.is_current()
        {
            return Ok(active.generation);
        }
        let Some(lease) = dispatcher.udp_target_lease(address)? else {
            return Ok(0);
        };
        let mut entries = self
            .observed
            .get_or_init(Mutex::default)
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !lease.is_current() {
            return Err(UdpDispatchError::MappingWithdrawn);
        }
        let generation = if let Some(prior) = entries.get(&address) {
            if prior.lease.is_current() {
                return Ok(prior.generation);
            }
            prior
                .generation
                .checked_add(1)
                .ok_or(UdpDispatchError::MappingCapacity)?
        } else {
            0
        };
        entries.insert(address, Allocation { generation, lease });
        Ok(generation)
    }

    pub(super) fn scope(self: &Arc<Self>, generation: u64) -> ReplyScope {
        ReplyScope {
            book: Arc::clone(self),
            generation,
        }
    }
}

#[derive(Clone, Default)]
pub(super) struct ReplyScope {
    book: Arc<Aliases>,
    generation: u64,
}

impl ReplyScope {
    pub(super) fn permits(&self, address: &Destination) -> bool {
        match address.host() {
            Host::Domain(_) => true,
            Host::Ip(ip) => self
                .book
                .known(ip.to_canonical())
                .is_none_or(|live| live.generation == self.generation && live.lease.is_current()),
        }
    }
}
