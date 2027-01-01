// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A routed destination belongs to one original target per mapping. DNS
//! resolution and per-interface socket selection happen at a different layer.
use super::super::capacity::{BucketCapacity, MappingPermit};
use super::{LogicalDestKey, SlotGroupKey, UdpDispatchError};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};

struct Target {
    original: LogicalDestKey,
    writers: usize,
}

struct Mapping {
    permit: Arc<MappingPermit>,
    targets: HashMap<LogicalDestKey, Target>,
}

#[derive(Default)]
pub(super) struct Mappings(Mutex<HashMap<SlotGroupKey, Vec<Mapping>>>);

/// An in-flight first send holds its claim across bind and submission. Only
/// a successful write transfers a reference to the live reverse mapping.
pub(super) struct Claim {
    registry: Arc<Mappings>,
    group: SlotGroupKey,
    effective: LogicalDestKey,
    permit: Arc<MappingPermit>,
}

impl Claim {
    pub(super) fn owner(&self) -> Weak<MappingPermit> {
        Arc::downgrade(&self.permit)
    }

    pub(super) fn group(&self) -> &SlotGroupKey {
        &self.group
    }
}

impl Mappings {
    pub(super) fn claim(
        self: &Arc<Self>,
        capacity: &BucketCapacity,
        group: SlotGroupKey,
        original: &LogicalDestKey,
        effective: LogicalDestKey,
    ) -> Result<Arc<Claim>, UdpDispatchError> {
        let mut groups = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // A concurrent first write must find its existing owner even if an
        // earlier mapping has since freed a position for this destination.
        let available = groups.get_mut(&group).and_then(|owners| {
            let occupied = owners.iter().position(|mapping| {
                mapping
                    .targets
                    .get(&effective)
                    .is_some_and(|t| t.original == *original)
            });
            let index = occupied.or_else(|| {
                owners
                    .iter()
                    .position(|mapping| !mapping.targets.contains_key(&effective))
            })?;
            owners.get_mut(index)
        });
        let permit = if let Some(mapping) = available {
            let target = mapping
                .targets
                .entry(effective.clone())
                .or_insert_with(|| Target {
                    original: original.clone(),
                    writers: 0,
                });
            target.writers = target
                .writers
                .checked_add(1)
                .ok_or(UdpDispatchError::MappingCapacity)?;
            Arc::clone(&mapping.permit)
        } else {
            let permit = capacity.reserve()?;
            let target = Target {
                original: original.clone(),
                writers: 1,
            };
            groups.entry(group.clone()).or_default().push(Mapping {
                permit: Arc::clone(&permit),
                targets: HashMap::from([(effective.clone(), target)]),
            });
            permit
        };
        Ok(Arc::new(Claim {
            registry: Arc::clone(self),
            group,
            effective,
            permit,
        }))
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        let mut groups = self
            .registry
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(owners) = groups.get_mut(&self.group) else {
            return;
        };
        owners.retain_mut(|mapping| {
            if Arc::ptr_eq(&mapping.permit, &self.permit)
                && let Some(target) = mapping.targets.get_mut(&self.effective)
            {
                target.writers -= 1;
                if target.writers == 0 {
                    mapping.targets.remove(&self.effective);
                }
            }
            !mapping.targets.is_empty()
        });
        if owners.is_empty() {
            groups.remove(&self.group);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adaptive_udp_nat_pool::capacity::MappingCapacity;
    use crate::udp_hooks::LogicalHostKey;

    fn endpoint(port: u16) -> LogicalDestKey {
        LogicalDestKey {
            host: LogicalHostKey::Ip([192, 0, 2, 1].into()),
            port,
        }
    }

    #[test]
    fn overlapping_first_sends_hold_only_their_own_positions() {
        let capacity = MappingCapacity::new(None, Some(2));
        let mut buckets = HashMap::new();
        let opening = capacity
            .admit(buckets.entry(()), Arc::new)
            .expect("client admission");
        let scope = Arc::clone(&opening.bucket);
        let registry = Arc::new(Mappings::default());
        let claim =
            |from, to| registry.claim(&scope, SlotGroupKey::Eim, &endpoint(from), endpoint(to));

        let one = claim(1, 80).expect("first");
        drop(opening);
        let duplicate = claim(1, 80).expect("duplicate pending write");
        let two = claim(2, 80).expect("collision");
        let three = claim(3, 90).expect("compatible");
        let four = claim(4, 90).expect("second compatible");
        assert!(one.owner().ptr_eq(&duplicate.owner()));
        assert!(one.owner().ptr_eq(&three.owner()));
        assert!(two.owner().ptr_eq(&four.owner()));
        assert!(!one.owner().ptr_eq(&two.owner()));

        drop(one);
        assert!(matches!(
            claim(5, 80),
            Err(UdpDispatchError::MappingCapacity)
        ));
        drop(duplicate);
        let pending = claim(2, 80).expect("prefer an existing assignment over a vacancy");
        assert!(two.owner().ptr_eq(&pending.owner()));
        let next = claim(5, 80).expect("position released after both attempts");
        assert!(next.owner().ptr_eq(&three.owner()));
        drop((pending, two, three, four, next));
        assert!(registry.0.lock().expect("no stale entries").is_empty());
        let a = claim(6, 80).expect("first reused");
        let b = claim(7, 80).expect("second reused");
        assert!(!a.owner().ptr_eq(&b.owner()));
    }
}
