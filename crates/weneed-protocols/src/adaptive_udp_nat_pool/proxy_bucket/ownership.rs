// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A wire endpoint can have only one original owner per proxy association.
//! The index is mutated under the bucket lock before making a packet visible
//! to the writer. Only successful writes populate the reader's reverse map.

use super::super::capacity::MappingPermit;
use super::{
    LogicalDestKey, LogicalHostKey, NativeTunUdpNatPolicy, ProxyAssocDatagram, UdpAssociationMode,
};
use crate::policy_types::GroupCancellation;
use crate::udp_hooks::{ServerUdpOutboundKind, UdpDispatchError};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use weneed_reality_server_flight::CancellationToken;

type Sender = mpsc::Sender<ProxyAssocDatagram>;

#[derive(Clone, Eq, PartialEq)]
enum Partition {
    Shared,
    Host(LogicalHostKey, LogicalHostKey),
    Domain(LogicalDestKey),
    Fixed(LogicalDestKey),
}

pub(super) struct Claim {
    original: LogicalDestKey,
    wire: LogicalDestKey,
    disable_unmapping: bool,
    partition: Partition,
    group: Option<Arc<GroupCancellation>>,
}

impl Claim {
    pub(super) fn new(
        packet: &ProxyAssocDatagram,
        multiple: bool,
        mapping: NativeTunUdpNatPolicy,
        mode: UdpAssociationMode,
        selection: &ServerUdpOutboundKind,
    ) -> Self {
        let original = LogicalDestKey::from_destination(&packet.original_dest);
        let wire = LogicalDestKey::from_destination(&packet.effective_dest);
        let partition = if !multiple
            || mapping == NativeTunUdpNatPolicy::AddressAndPortDependent
            || mode == UdpAssociationMode::PerTarget
        {
            Partition::Fixed(original.clone())
        } else if mode == UdpAssociationMode::PerDomain
            && (matches!(wire.host, LogicalHostKey::Domain(_))
                || matches!(original.host, LogicalHostKey::Domain(_)))
        {
            Partition::Domain(original.clone())
        } else if mapping == NativeTunUdpNatPolicy::AddressDependent {
            Partition::Host(original.host.clone(), wire.host.clone())
        } else {
            Partition::Shared
        };
        let group = match selection {
            ServerUdpOutboundKind::Direct { binding, .. } => binding.group_cancel.clone(),
            ServerUdpOutboundKind::Proxy { group_cancel, .. } => group_cancel.clone(),
            ServerUdpOutboundKind::Blackhole => None,
        };
        Self {
            original,
            wire,
            partition,
            group,
            disable_unmapping: packet.disable_domain_unmapping,
        }
    }

    pub(super) fn multiple(&self) -> bool {
        !matches!(self.partition, Partition::Fixed(_))
    }

    pub(super) fn domain_only(&self) -> bool {
        matches!(self.partition, Partition::Domain(_))
            && matches!(self.wire.host, LogicalHostKey::Domain(_))
    }

    pub(super) fn cancelled(&self) -> bool {
        self.group
            .as_deref()
            .is_some_and(GroupCancellation::is_cancelled)
    }
}

struct Owner {
    first: LogicalDestKey,
    partition: Partition,
    group: Option<Arc<GroupCancellation>>,
    sender: Sender,
    targets: Arc<Mutex<Targets>>,
}

struct Forward {
    wire: LogicalDestKey,
    disable_unmapping: bool,
    // Zero means at least one send may have reached the carrier. Never
    // withdraw this entry because a later packet fails or is cancelled.
    pending: usize,
}

#[derive(Default)]
struct Targets {
    forward: HashMap<LogicalDestKey, Forward>,
    reverse: HashMap<LogicalDestKey, LogicalDestKey>,
    permit: Option<Arc<MappingPermit>>,
    unused: Option<CancellationToken>,
    retired: bool,
}

impl Targets {
    fn insert(&mut self, claim: &Claim) {
        self.reverse
            .insert(claim.wire.clone(), claim.original.clone());
        self.forward.insert(
            claim.original.clone(),
            Forward {
                wire: claim.wire.clone(),
                disable_unmapping: claim.disable_unmapping,
                pending: 1,
            },
        );
    }

    fn accepts(&self, claim: &Claim) -> bool {
        !self.retired
            && self.forward.get(&claim.original).is_none_or(|entry| {
                entry.wire == claim.wire && entry.disable_unmapping == claim.disable_unmapping
            })
            && self
                .reverse
                .get(&claim.wire)
                .is_none_or(|key| *key == claim.original)
    }
}

/// A live worker owns its slot until close, unless all offers are withdrawn
/// before any write. Never cancel a transport supplied by a preopened owner.
pub(super) struct Lifetime {
    targets: Arc<Mutex<Targets>>,
    unused: CancellationToken,
}

impl Lifetime {
    pub(super) async fn unused(&self) {
        self.unused.cancelled().await;
    }
}

impl Drop for Lifetime {
    fn drop(&mut self) {
        let permit = self
            .targets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .permit
            .take();
        drop(permit);
    }
}

/// Each generation owns its own target table. A late cancellation never
/// reaches a replacement, and no pending datagram retains a channel sender.
pub(super) struct Reservation {
    targets: Arc<Mutex<Targets>>,
    original: LogicalDestKey,
    committed: bool,
}

impl Reservation {
    fn new(targets: &Arc<Mutex<Targets>>, original: &LogicalDestKey) -> Self {
        Self {
            targets: Arc::clone(targets),
            original: original.clone(),
            committed: false,
        }
    }

    pub(super) fn activate(&self, permit: Arc<MappingPermit>, preopened: bool) -> Lifetime {
        let unused = CancellationToken::new();
        let mut targets = self
            .targets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        targets.permit = Some(permit);
        if !preopened {
            targets.unused = Some(unused.clone());
        }
        Lifetime {
            targets: Arc::clone(&self.targets),
            unused,
        }
    }

    pub(super) fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut targets = self
            .targets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(entry) = targets.forward.get_mut(&self.original) else {
            return;
        };
        if self.committed {
            entry.pending = 0;
            targets.unused = None;
        } else if entry.pending > 1 {
            entry.pending -= 1;
        } else if entry.pending == 1
            && let Some(removed) = targets.forward.remove(&self.original)
        {
            targets.reverse.remove(&removed.wire);
            if targets.forward.is_empty()
                && let Some(unused) = targets.unused.take()
            {
                targets.retired = true;
                let permit = targets.permit.take();
                drop(targets);
                drop(permit);
                unused.cancel();
            }
        }
    }
}

impl Owner {
    fn compatible(&self, claim: &Claim) -> bool {
        // A multi-target candidate may have opened as a fixed stream.
        let fixed_owner =
            matches!(claim.partition, Partition::Fixed(_)) && self.first == claim.original;
        if self.sender.is_closed() || (!fixed_owner && self.partition != claim.partition) {
            return false;
        }
        match (&self.group, &claim.group) {
            (None, None) => true,
            (Some(a), Some(b)) => a.same_generation(b),
            _ => false,
        }
    }

    fn accepts(&self, claim: &Claim) -> Option<bool> {
        if !self.compatible(claim) {
            return None;
        }
        let targets = self
            .targets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        targets
            .accepts(claim)
            .then(|| targets.forward.contains_key(&claim.original))
    }

    fn reserve(&self, claim: &Claim) -> Result<Option<Reservation>, UdpDispatchError> {
        let mut targets = self
            .targets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if targets.retired {
            return Err(UdpDispatchError::MappingWithdrawn);
        }
        if !self.compatible(claim) || !targets.accepts(claim) {
            return Err(super::cancelled());
        }
        if let Some(entry) = targets.forward.get_mut(&claim.original) {
            if entry.pending == 0 {
                return Ok(None);
            }
            entry.pending = entry
                .pending
                .checked_add(1)
                .ok_or(UdpDispatchError::MappingCapacity)?;
        } else {
            targets.insert(claim);
        }
        Ok(Some(Reservation::new(&self.targets, &claim.original)))
    }
}

#[derive(Default)]
pub(super) struct Ownership {
    owners: BTreeMap<u64, Owner>,
    // Only confirmed targets can be indexed here. Provisional entries can
    // disappear asynchronously without retaining stale keys in this cache.
    recent: HashMap<LogicalDestKey, u64>,
}

impl Ownership {
    pub(super) fn reserve(&mut self, id: u64, sender: Sender, claim: &Claim) -> Reservation {
        let mut targets = Targets::default();
        targets.insert(claim);
        let owner = Owner {
            first: claim.original.clone(),
            partition: claim.partition.clone(),
            group: claim.group.clone(),
            sender,
            targets: Arc::new(Mutex::new(targets)),
        };
        let reservation = Reservation::new(&owner.targets, &claim.original);
        self.owners.insert(id, owner);
        reservation
    }

    pub(super) fn candidate(&self, claim: &Claim) -> Option<(u64, Sender)> {
        if let Some(&id) = self.recent.get(&claim.original)
            && let Some(owner) = self.owners.get(&id)
            && owner.accepts(claim) == Some(true)
        {
            return Some((id, owner.sender.clone()));
        }
        let mut vacant = None;
        for (&id, owner) in &self.owners {
            match owner.accepts(claim) {
                Some(true) => return Some((id, owner.sender.clone())),
                Some(false) if vacant.is_none() => vacant = Some(id),
                _ => {}
            }
        }
        let id = vacant?;
        Some((id, self.owners.get(&id)?.sender.clone()))
    }

    /// Revalidate after obtaining channel capacity outside the bucket lock.
    pub(super) fn claim(
        &mut self,
        id: u64,
        claim: &Claim,
    ) -> Result<Option<Reservation>, UdpDispatchError> {
        let owner = self.owners.get(&id).ok_or_else(super::cancelled)?;
        let reservation = owner.reserve(claim)?;
        if reservation.is_none() && self.recent.get(&claim.original) != Some(&id) {
            self.recent.insert(claim.original.clone(), id);
        }
        Ok(reservation)
    }

    pub(super) fn remove(&mut self, id: u64) {
        if let Some(owner) = self.owners.remove(&id) {
            let targets = owner
                .targets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for key in targets.forward.keys() {
                if self.recent.get(key) == Some(&id) {
                    self.recent.remove(key);
                }
            }
        }
    }

    pub(super) fn live(&mut self) -> usize {
        let closed: Vec<_> = self
            .owners
            .iter()
            .filter_map(|(&id, owner)| owner.sender.is_closed().then_some(id))
            .collect();
        for id in closed {
            self.remove(id);
        }
        self.owners.len()
    }
}
