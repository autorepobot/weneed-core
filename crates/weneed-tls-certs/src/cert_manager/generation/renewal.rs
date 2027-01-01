// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A replacement fact survives a delayed scheduling request and a restart.
//! It never grants authority to adopt an unrelated certificate.
use serde::{Deserialize, Serialize};
use weneed_reality_server_flight::CancellationToken;

use super::{
    Epoch, Fault, Guard, Metadata, Result, Snapshot, Store, authorized, files, publication::Receipt,
};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Schedule {
    epoch: Epoch,
    meta: Metadata,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Replacement {
    provider: String,
    cert_id: String,
    expires: u64,
}

fn same_certificate(a: &Metadata, b: &Metadata) -> bool {
    a.provider_kind == b.provider_kind
        && a.domains_fingerprint == b.domains_fingerprint
        && a.issued_at_unix == b.issued_at_unix
        && a.expires_at_unix == b.expires_at_unix
        && a.ari_cert_id == b.ari_cert_id
}

impl Store<'_> {
    fn replacements(&self) -> Result<Vec<Replacement>> {
        Ok(files::read_record(&self.root.join("replaced"))?.unwrap_or_default())
    }

    pub(super) fn apply_replacement(&self, meta: &mut Metadata) -> Result<()> {
        if let Some(id) = &meta.ari_cert_id
            && self
                .replacements()?
                .iter()
                .any(|r| r.provider == meta.domains_fingerprint && r.cert_id == *id)
        {
            meta.ari_last_replaced_cert_id = Some(id.clone());
        }
        Ok(())
    }

    /// Persist the fact first. Even when the selected receipt is unreadable
    /// or the active certificate has changed, never patch its metadata here.
    pub fn remember_replaced(
        &self,
        id: &str,
        expires: u64,
        now: u64,
        stop: &CancellationToken,
    ) -> Result<Snapshot> {
        let _permission = self.access(stop)?;
        let _guard = Guard::storage(&self.root)?;
        let mut entries = self.replacements()?;
        entries.retain(|r| r.expires > now);
        if !entries
            .iter()
            .any(|r| r.provider == self.owner.fingerprint && r.cert_id == id)
        {
            entries.push(Replacement {
                provider: self.owner.fingerprint.clone(),
                cert_id: id.to_owned(),
                expires,
            });
            files::write_record(&self.root.join("replaced"), &entries)?;
        }
        self.reconcile_locked(now, stop)
    }

    pub(super) fn read_schedule(&self, entry: &Receipt, meta: &mut Metadata) -> Result<bool> {
        let path = self.slot_path(entry.slot, "renewal");
        let needs_repair = match files::read_record::<Schedule>(&path) {
            Ok(Some(update))
                if update.epoch == entry.id && same_certificate(&update.meta, &entry.initial) =>
            {
                *meta = update.meta;
                false
            }
            Ok(None) => false,
            Ok(Some(_)) | Err(Fault::Damaged) => true,
            Err(error) => return Err(error),
        };
        self.apply_replacement(meta)?;
        Ok(needs_repair)
    }

    pub(super) fn write_schedule(&self, entry: &Receipt, meta: &Metadata) -> Result<()> {
        let record = Schedule {
            epoch: entry.id,
            meta: meta.clone(),
        };
        files::write_record(&self.slot_path(entry.slot, "renewal"), &record)
    }

    pub fn save_schedule(
        &self,
        expected: Option<Epoch>,
        meta: &Metadata,
        stop: &CancellationToken,
    ) -> Result<()> {
        let _permission = self.access(stop)?;
        let _guard = Guard::storage(&self.root)?;
        let head = self.current()?.ok_or(Fault::Changed)?;
        if Some(head.active.id) != expected || !same_certificate(&head.active.initial, meta) {
            return Err(Fault::Changed);
        }
        let active = self.read_active(&head.active)?;
        let mut next = meta.clone();
        if active.meta.ari_last_replaced_cert_id == active.meta.ari_cert_id {
            next.ari_last_replaced_cert_id = active.meta.ari_last_replaced_cert_id;
        }
        authorized(stop)?;
        self.write_schedule(&head.active, &next)
    }
}
