// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Rename selects the verified generation. An active owner confirms the
//! selection before serving it. Retiring older material is independent.
//! A, B and C are fixed addresses, not a chronology. During a rollover at
//! most one current, one previous and one uncommitted slot are needed.
use std::path::PathBuf;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use weneed_reality_server_flight::CancellationToken;

use super::retention::{Import, Migration};
use super::{
    Active, Epoch, Fault, Metadata, Result, Store, authorized, files, material::Material, usable,
};
use crate::cert_crypto::sha256_hex;

#[cfg(test)]
#[path = "../../unit_tests/issued_commit_tests.rs"]
mod outcome_tests;

const CURRENT: &str = "current";
const PENDING: &str = "pending";
const RETENTION_SECS: u64 = 72 * 60 * 60;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) enum Slot {
    A,
    B,
    C,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Receipt {
    pub slot: Slot,
    pub id: Epoch,
    pub initial: Metadata,
    pub chain_digest: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Manifest {
    pub active: Receipt,
    predecessor: Option<Epoch>,
    previous: Option<Receipt>,
    pub activated_at: Option<u64>,
    retired: Vec<Slot>,
    // Only an unfinished selection carries this preimage. An activated
    // generation cannot use this path to re-enable an older certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    interrupted: Option<Box<Committed>>,
    // One obligation per data directory. It is independent of the current
    // standby, and survives replacement or an interrupted confirmation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    legacy_migration: Option<Box<Migration>>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Committed {
    active: Receipt,
    predecessor: Option<Epoch>,
    previous: Option<Receipt>,
    activated_at: u64,
    retired: Vec<Slot>,
}

impl Committed {
    fn capture(head: &Manifest) -> Result<Box<Self>> {
        Ok(Box::new(Self {
            active: head.active.clone(),
            predecessor: head.predecessor,
            previous: head.previous.clone(),
            activated_at: head.activated_at.ok_or(Fault::Unconfirmed)?,
            retired: head.retired.clone(),
        }))
    }

    fn restore(self, legacy_migration: Option<Box<Migration>>) -> Manifest {
        Manifest {
            active: self.active,
            predecessor: self.predecessor,
            previous: self.previous,
            activated_at: Some(self.activated_at),
            retired: self.retired,
            interrupted: None,
            legacy_migration,
        }
    }
}

impl Manifest {
    pub(super) fn maintain_originals(&self, store: &Store<'_>, stop: &CancellationToken) {
        let (Some(legacy), Some(activated)) = (self.legacy_migration.as_ref(), self.activated_at)
        else {
            return;
        };
        legacy.maintain(store, &self.active, activated, stop, |updated| {
            authorized(stop)?;
            let mut record = self.clone();
            record.legacy_migration = Some(Box::new(updated.clone()));
            files::write_record(&store.root.join(CURRENT), &record)
        });
    }

    fn used(&self, slot: Slot) -> bool {
        self.active.slot == slot || self.previous.as_ref().is_some_and(|p| p.slot == slot)
    }

    fn validate(&self) -> Result<()> {
        if self.predecessor == Some(self.active.id)
            || self
                .previous
                .as_ref()
                .is_some_and(|p| p.slot == self.active.slot || Some(p.id) != self.predecessor)
            || self.interrupted.as_ref().is_some_and(|old| {
                self.activated_at.is_some()
                    || Some(old.active.id) != self.predecessor
                    || old.active.slot == self.active.slot
                    || old
                        .previous
                        .as_ref()
                        .is_some_and(|p| p.slot == self.active.slot)
                    || old.retired.contains(&self.active.slot)
            })
            || self.retired.len() > 2
            || self.retired.iter().any(|s| self.used(*s))
        {
            return Err(Fault::Damaged);
        }
        Ok(())
    }

    fn next(old: Option<&Self>, active: Receipt) -> Result<Self> {
        // Preparation cannot decide eligibility. Preserve the committed
        // predecessor, including its exact rollback and retirement state.
        let intent = Self {
            active,
            predecessor: old.map(|head| head.active.id),
            previous: None,
            activated_at: None,
            retired: Vec::new(),
            interrupted: old.map(Committed::capture).transpose()?,
            legacy_migration: old.and_then(|head| head.legacy_migration.clone()),
        };
        intent.validate()?;
        Ok(intent)
    }

    fn activate(&mut self, effective: u64) -> Result<()> {
        if self.activated_at.is_some() {
            return Err(Fault::Changed);
        }
        if let Some(snapshot) = self.interrupted.take() {
            // Only the actual, previously confirmed current receipt can
            // become the new standby. Never promote a prior standby or a
            // slot previously classified as retired.
            let previously_valid = usable(&snapshot.active.initial, snapshot.activated_at);
            let prior = snapshot.restore(None);
            prior.validate()?;
            self.retired = prior.retired;
            self.retired.extend(prior.previous.map(|item| item.slot));
            if previously_valid && usable(&prior.active.initial, effective) {
                self.previous = Some(prior.active);
            } else {
                self.previous = None;
                self.retired.push(prior.active.slot);
            }
        }
        self.activated_at = Some(effective);
        self.validate()
    }
}

impl Store<'_> {
    pub(super) fn slot_path(&self, slot: Slot, kind: &str) -> PathBuf {
        let name = match slot {
            Slot::A => "a",
            Slot::B => "b",
            Slot::C => "c",
        };
        self.root.join(format!("{name}.{kind}"))
    }

    fn record(&self, name: &str) -> Result<Option<Manifest>> {
        let head = files::read_record::<Manifest>(&self.root.join(name))?;
        if let Some(record) = &head {
            record.validate()?;
            if !self.owner.matches(&record.active.initial) {
                return Err(Fault::Foreign);
            }
        }
        Ok(head)
    }

    pub(super) fn current(&self) -> Result<Option<Manifest>> {
        self.record(CURRENT)
    }

    pub(super) fn check_absent(&self) -> Result<()> {
        if files::regular(&self.root.join(PENDING))? {
            return Err(Fault::Busy);
        }
        for slot in [Slot::A, Slot::B, Slot::C] {
            self.check_empty(slot)?;
        }
        Ok(())
    }

    pub(super) fn staging_slot(&self, current: Option<&Manifest>) -> Result<Slot> {
        let slot = [Slot::A, Slot::B, Slot::C]
            .into_iter()
            .find(|s| current.is_none_or(|h| !h.used(*s) && !h.retired.contains(s)))
            .ok_or(Fault::RetirementPending)?;
        self.check_empty(slot)?;
        // A previous index rename may have succeeded just before a failed
        // directory flush. Confirm the record before reusing an empty slot.
        if current.is_some() {
            files::sync_parent(&self.root.join(CURRENT))?;
        }
        Ok(slot)
    }

    fn check_empty(&self, slot: Slot) -> Result<()> {
        for kind in ["key", "pem", "renewal"] {
            if files::regular(&self.slot_path(slot, kind))? {
                return Err(Fault::Unrecognized);
            }
        }
        Ok(())
    }

    fn release(&self, slot: Slot) -> Result<()> {
        for kind in ["key", "pem", "renewal"] {
            files::remove(&self.slot_path(slot, kind))?;
        }
        Ok(())
    }

    fn expire_standby(&self, head: &mut Manifest, now: u64) -> Result<()> {
        let activation = head.activated_at.ok_or(Fault::Unconfirmed)?;
        let Some(previous) = head.previous.as_ref() else {
            return Ok(());
        };
        let deadline = activation
            .saturating_add(RETENTION_SECS)
            .min(previous.initial.expires_at_unix);
        if now >= deadline {
            let mut updated = head.clone();
            updated.previous = None;
            updated.retired.push(previous.slot);
            files::write_record(&self.root.join(CURRENT), &updated)?;
            *head = updated;
        }
        Ok(())
    }

    fn retire_slot(&self, head: &mut Manifest, slot: Slot) -> Result<()> {
        if head.used(slot) || !head.retired.contains(&slot) {
            return Err(Fault::Damaged);
        }
        self.release(slot)?;
        // Each slot remains reserved until its removal and its own change
        // to the durable retirement list have both been confirmed.
        #[cfg(test)]
        outcome_tests::before(outcome_tests::Operation::SyncRetirement)?;
        files::sync_parent(&self.root.join(CURRENT))?;
        let mut updated = head.clone();
        updated.retired.retain(|&pending| pending != slot);
        #[cfg(test)]
        outcome_tests::before(outcome_tests::Operation::ClearRetirement)?;
        files::write_record(&self.root.join(CURRENT), &updated)?;
        *head = updated;
        Ok(())
    }

    fn maintain(&self, head: &mut Manifest, now: u64) {
        let deferred = |operation: &str, error| {
            weneed_platform_net::log_runtime::emit_global_runtime_warn(
                "certificates",
                &format!("Certificate {operation} deferred after publication: {error}"),
            );
        };
        if let Err(error) = self.expire_standby(head, now) {
            // A failed directory sync may follow a successful rename.
            // The in-memory selection is no longer safe for other writes.
            deferred("standby retirement", error);
            return;
        }
        // On recovery a visible retirement decision can still be awaiting
        // directory confirmation. Establish it before removing any material.
        if !head.retired.is_empty()
            && let Err(error) = files::sync_parent(&self.root.join(CURRENT))
        {
            deferred("retirement confirmation", error);
            return;
        }
        // Use a stable worklist. A reader of one slot must not prevent
        // progress on a different, already retired generation.
        for slot in head.retired.clone() {
            if let Err(error) = self.retire_slot(head, slot) {
                deferred("slot cleanup", error);
            }
        }
    }

    pub(super) fn verified(&self, entry: &Receipt) -> Result<Active> {
        let material = Material::read(
            &self.slot_path(entry.slot, "pem"),
            &self.slot_path(entry.slot, "key"),
        )?;
        if sha256_hex(&material.chain) != entry.chain_digest {
            return Err(Fault::Damaged);
        }
        self.owner.verify(&material, &entry.initial)
    }

    pub(super) fn read_active(&self, entry: &Receipt) -> Result<Active> {
        let mut active = self.verified(entry)?;
        self.read_schedule(entry, &mut active.meta)?;
        Ok(active)
    }

    fn commit_intent(&self, next: &Manifest, now: u64, stop: &CancellationToken) -> Result<()> {
        let path = self.root.join(CURRENT);
        authorized(stop)?;
        #[cfg(test)]
        outcome_tests::before(outcome_tests::Operation::Select)?;
        if !usable(&next.active.initial, self.current_time(now)) {
            return Err(Fault::ValidityChanged);
        }
        std::fs::rename(self.root.join(PENDING), &path).map_err(|_| Fault::Write)?;
        #[cfg(test)]
        super::tests::checkpoint("renamed");
        Ok(())
    }

    // Undo an unconfirmed transaction only. Preserve the previous activation
    // time, standby and retirement list, even across a process interruption.
    fn cancel_unconfirmed(&self, head: &mut Manifest, now: u64) -> Result<()> {
        if head.activated_at.is_some() {
            return Err(Fault::Changed);
        }
        if let Some(previous) = head.interrupted.take() {
            let mut prior = previous.restore(head.legacy_migration.take());
            if Some(prior.active.id) != head.predecessor || prior.used(head.active.slot) {
                return Err(Fault::Changed);
            }
            self.verified(&prior.active)?;
            prior.retired.push(head.active.slot);
            prior.validate()?;
            files::write_record(&self.root.join(CURRENT), &prior)
                .map_err(|_| Fault::Unconfirmed)?;
            // Rollback restores the original activation time. The clock
            // used to expire an older standby must reflect this recovery.
            self.maintain(&mut prior, self.current_time(now));
        } else if head.predecessor.is_none() && !files::regular(&self.root.join(PENDING))? {
            // No earlier generation. Preserve the intent until removal is
            // complete so another interruption cannot strand unowned files.
            std::fs::rename(self.root.join(CURRENT), self.root.join(PENDING))
                .map_err(|_| Fault::Unconfirmed)?;
            files::sync_parent(&self.root.join(PENDING)).map_err(|_| Fault::Unconfirmed)?;
            self.discard(head.active.slot)?;
        } else {
            return Err(Fault::Unconfirmed);
        }
        Ok(())
    }

    // Only a live owner holding the storage guard can reach this point.
    // Until confirmation the selected files must remain intact, even if
    // this process is cancelled or cannot synchronize the directory.
    fn confirm(&self, head: &mut Manifest, now: u64, stop: &CancellationToken) -> Result<u64> {
        let path = self.root.join(CURRENT);
        #[cfg(test)]
        outcome_tests::before(outcome_tests::Operation::SyncSelection)
            .map_err(|_| Fault::Unconfirmed)?;
        files::sync_parent(&path).map_err(|_| Fault::Unconfirmed)?;
        authorized(stop).map_err(|_| Fault::Unconfirmed)?;
        // The shared current generation is effective only after durable
        // selection by an activated host. Staging time is not retention time.
        let effective = self.current_time(now);
        if !usable(&head.active.initial, effective) {
            self.cancel_unconfirmed(head, effective)?;
            return Err(Fault::ValidityChanged);
        }
        if head
            .interrupted
            .as_ref()
            .is_some_and(|prior| !self.owner.matches(&prior.active.initial))
        {
            return Err(Fault::Foreign);
        }
        head.activate(effective)?;
        #[cfg(test)]
        outcome_tests::before(outcome_tests::Operation::RecordActivation)
            .map_err(|_| Fault::Unconfirmed)?;
        files::write_record(&path, head).map_err(|_| Fault::Unconfirmed)?;
        #[cfg(test)]
        super::tests::checkpoint("committed");
        Ok(effective)
    }

    fn discard(&self, slot: Slot) -> Result<()> {
        self.release(slot)?;
        files::remove(&self.root.join(PENDING))
    }

    pub(super) fn resume(&self, now: u64, stop: &CancellationToken) -> Result<()> {
        let mut head = self.current()?;
        if let Some(pending) = self.record(PENDING)? {
            if pending.activated_at.is_some()
                || pending.predecessor != head.as_ref().map(|h| h.active.id)
                || head.as_ref().is_some_and(|h| {
                    h.activated_at.is_none()
                        || h.used(pending.active.slot)
                        || h.retired.contains(&pending.active.slot)
                })
            {
                return Err(Fault::Changed);
            }
            match self.verified(&pending.active) {
                Ok(active) if usable(&active.meta, self.current_time(now)) => {
                    // Retention starts at activation, not at the interrupted
                    // attempt. Never take a retirement list from a stale intent.
                    let mut next = Manifest::next(head.as_ref(), pending.active)?;
                    if head.is_none() {
                        next.legacy_migration = pending.legacy_migration;
                    }
                    authorized(stop)?;
                    files::write_record(&self.root.join(PENDING), &next)?;
                    match self.commit_intent(&next, now, stop) {
                        Ok(()) => head = Some(next),
                        Err(Fault::ValidityChanged) => self.discard(next.active.slot)?,
                        Err(error) => return Err(error),
                    }
                }
                Ok(_) | Err(Fault::Damaged) => self.discard(pending.active.slot)?,
                Err(e) => return Err(e),
            }
        }
        if let Some(head) = &mut head {
            let maintenance_time = if head.activated_at.is_some() {
                // A second inspection in this cycle can follow a corrected
                // clock and a completed selection. Discard the older sample.
                self.current_time(now)
            } else {
                self.verified(&head.active)?;
                match self.confirm(head, now, stop) {
                    Ok(effective) => effective,
                    Err(Fault::ValidityChanged) => return Ok(()),
                    Err(error) => return Err(error),
                }
            };
            self.maintain(head, maintenance_time);
        }
        Ok(())
    }

    pub(super) fn install(
        &self,
        old: Option<&Manifest>,
        material: &Material,
        meta: &Metadata,
        now: u64,
        stop: &CancellationToken,
        import: Option<Import>,
    ) -> Result<Active> {
        self.owner.verify(material, meta)?;
        if !usable(meta, self.current_time(now)) {
            return Err(Fault::ValidityChanged);
        }
        let slot = self.staging_slot(old)?;
        let mut id = [0; 16];
        SystemRandom::new()
            .fill(&mut id)
            .map_err(|_| Fault::Write)?;
        let receipt = Receipt {
            slot,
            id,
            initial: meta.clone(),
            chain_digest: sha256_hex(&material.chain),
        };
        let mut next = Manifest::next(old, receipt)?;
        if let Some(source) = import {
            if old.is_some() || self.owner.kind != "acme" {
                return Err(Fault::Changed);
            }
            next.legacy_migration = Some(Box::new(source.bind(&next.active)));
        }
        authorized(stop)?;
        files::write_record(&self.root.join(PENDING), &next)?;
        #[cfg(test)]
        super::tests::checkpoint("intent");
        let staged = (|| {
            files::stage(&self.slot_path(slot, "key"), &material.key)?;
            #[cfg(test)]
            super::tests::checkpoint("private-key");
            files::stage(&self.slot_path(slot, "pem"), &material.chain)?;
            #[cfg(test)]
            super::tests::checkpoint("chain");
            let active = self.verified(&next.active)?;
            files::sync_parent(&self.root.join(PENDING))?;
            #[cfg(test)]
            super::tests::checkpoint("verified");
            authorized(stop)?;
            Ok(active)
        })();
        let active = match staged {
            Ok(active) => active,
            Err(error) => {
                self.discard(slot)?;
                return Err(error);
            }
        };
        if let Err(error) = self.commit_intent(&next, now, stop) {
            self.discard(slot)?;
            return Err(error);
        }
        let effective = self.confirm(&mut next, now, stop)?;
        self.maintain(&mut next, effective);
        if !usable(&active.meta, self.current_time(now)) {
            return Err(Fault::ValidityChanged);
        }
        Ok(active)
    }
}
