// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One admitted UDP client can hold multiple, independently retired mappings.
use crate::udp_hooks::UdpDispatchError;
use crate::udp_hooks::slots::{AssociationSlot, AssociationSlots};
use std::collections::hash_map::Entry;
use std::sync::{Arc, Mutex, Weak};
use weneed_platform_net::connection_budget::InboundUdpSessionPermit;

pub(super) type MappingPermit = AssociationSlot<Option<InboundUdpSessionPermit>>;

pub(super) struct Admitted<T> {
    pub(super) bucket: Arc<T>,
    // If the first send is abandoned, the unused reservation dies with it.
    _opening: Option<Arc<MappingPermit>>,
}

pub(super) struct BucketCapacity {
    pool: MappingCapacity,
    opening: Mutex<Weak<MappingPermit>>,
}

impl BucketCapacity {
    pub(super) fn reserve(&self) -> Result<Arc<MappingPermit>, UdpDispatchError> {
        let first = std::mem::take(
            &mut *self
                .opening
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        first
            .upgrade()
            .map_or_else(|| self.pool.reserve().map(Arc::new), Ok)
    }
}

#[derive(Clone)]
pub(super) struct MappingCapacity {
    client: Option<Weak<InboundUdpSessionPermit>>,
    local_limit: usize,
    slots: Arc<AssociationSlots<Option<InboundUdpSessionPermit>>>,
}

impl MappingCapacity {
    pub(super) fn new(
        client: Option<&Arc<InboundUdpSessionPermit>>,
        local_limit: Option<usize>,
    ) -> Self {
        Self {
            client: client.map(Arc::downgrade),
            local_limit: local_limit.unwrap_or_default(),
            slots: AssociationSlots::new(),
        }
    }

    /// Reserve before publishing routing and idle state. Under the bucket
    /// lock only one writer can take the opening slot, even on a concurrent
    /// miss. A cached bucket alone never prolongs an unused reservation.
    pub(super) fn admit<K, T>(
        &self,
        entry: Entry<'_, K, Arc<T>>,
        create: impl FnOnce(BucketCapacity) -> T,
    ) -> Result<Admitted<T>, UdpDispatchError> {
        let mut opening = None;
        let bucket = match entry {
            Entry::Occupied(item) => Arc::clone(item.get()),
            Entry::Vacant(item) => {
                let permit = Arc::new(self.reserve()?);
                let capacity = BucketCapacity {
                    pool: self.clone(),
                    opening: Mutex::new(Arc::downgrade(&permit)),
                };
                opening = Some(permit);
                Arc::clone(item.insert(Arc::new(create(capacity))))
            }
        };
        Ok(Admitted {
            bucket,
            _opening: opening,
        })
    }

    fn reserve(&self) -> Result<MappingPermit, UdpDispatchError> {
        self.slots.acquire(|active| {
            if let Some(client) = self.client.as_ref() {
                let permit = client.upgrade().ok_or(UdpDispatchError::Dispatch(
                    crate::TcpDispatchError::Cancelled,
                ))?;
                return permit
                    .reserve_sibling()
                    .map(Some)
                    .ok_or(UdpDispatchError::MappingCapacity);
            }
            // Standalone dispatchers may have only a local limit.
            if self.local_limit != 0 && active >= self.local_limit {
                return Err(UdpDispatchError::MappingCapacity);
            }
            Ok(None)
        })
    }
}
