// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Provider-owned storage. Read-only inspection never commits a pending
//! publication. Only an activated provider may enter the recovery path.
mod files;
mod material;
mod publication;
mod renewal;
mod retention;

use std::fmt;
use std::path::{Path, PathBuf};

use rustls::sign::CertifiedKey;
use weneed_config_adapter::{
    NativeAcmePlan, NativeCloudflareOriginCaPlan, PersistedCertMetadataWire as Metadata,
};
use weneed_platform_net::LogRuntime;
use weneed_reality_server_flight::CancellationToken;

use files::Guard;
use material::{Legacy, Owner};
use publication::Manifest;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Fault {
    Busy,
    Lock,
    Read,
    Write,
    Unconfirmed,
    ValidityChanged,
    RetirementPending,
    Damaged,
    Unrecognized,
    Foreign,
    Cancelled,
    Changed,
}

impl fmt::Display for Fault {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::Busy => "certificate operation is owned by another worker",
            Self::Lock => "certificate storage requires working local file locks",
            Self::Read => "cannot inspect internal certificate storage",
            Self::Write => "could not commit internal certificate data",
            Self::Unconfirmed => "certificate selection changed and requires local confirmation",
            Self::ValidityChanged => "certificate is no longer usable at publication time",
            Self::RetirementPending => "no free certificate slot until prior retirement completes",
            Self::Damaged => "certificate generation failed its integrity check",
            Self::Unrecognized => "unrecognized object in internal certificate storage",
            Self::Foreign => "certificate does not meet the current provider requirements",
            Self::Cancelled => "certificate publication was cancelled",
            Self::Changed => "certificate generation changed before publication",
        })
    }
}
type Result<T> = std::result::Result<T, Fault>;

pub(super) struct Active {
    pub key: CertifiedKey,
    pub meta: Metadata,
}

pub(super) type Epoch = [u8; 16];

pub(super) struct Snapshot {
    pub epoch: Option<Epoch>,
    pub active: Option<Active>,
}

pub(super) fn usable(meta: &Metadata, now: u64) -> bool {
    meta.issued_at_unix <= now && now.saturating_add(60) < meta.expires_at_unix
}

fn authorized(stop: &CancellationToken) -> Result<()> {
    if stop.is_cancelled() {
        Err(Fault::Cancelled)
    } else {
        Ok(())
    }
}

pub(super) struct Store<'a> {
    directory: &'a Path,
    root: PathBuf,
    owner: Owner,
    registry: Option<&'a crate::live_reload::LiveReloadRegistry>,
    log: Option<&'a LogRuntime>,
}

impl<'a> Store<'a> {
    fn new(directory: &'a Path, owner: Owner) -> Self {
        Self {
            directory,
            root: directory.join(weneed_config_adapter::ISSUED_CERTIFICATE_DIRECTORY),
            owner,
            registry: None,
            log: None,
        }
    }

    pub fn for_registry(mut self, live: &'a crate::live_reload::LiveReloadRegistry) -> Self {
        self.registry = Some(live);
        self
    }

    pub fn with_log(mut self, logger: Option<&'a LogRuntime>) -> Self {
        self.log = logger;
        self
    }

    // An explicit fallback is used by detached storage tests. Live providers
    // must sample their adjusted clock again at every selection boundary.
    fn current_time(&self, fallback: u64) -> u64 {
        self.registry
            .map_or(fallback, |live| live.ntp_clock().now_unix_secs())
    }

    fn access(
        &self,
        stop: &CancellationToken,
    ) -> Result<Option<std::sync::RwLockReadGuard<'_, ()>>> {
        let permission = self
            .registry
            .map(|live| live.issuance.permission().ok_or(Fault::Cancelled))
            .transpose()?;
        authorized(stop)?;
        Ok(permission)
    }

    pub fn acme(plan: &'a NativeAcmePlan, fp: &str) -> Self {
        Self::new(&plan.data_dir, Owner::acme(plan, fp))
    }

    pub fn cloudflare(plan: &'a NativeCloudflareOriginCaPlan, fp: &str) -> Self {
        Self::new(&plan.data_dir, Owner::cloudflare(plan, fp))
    }

    #[cfg(test)]
    pub fn fixture(directory: &'a Path, fp: &str) -> Self {
        Self::new(
            directory,
            Owner {
                kind: "acme",
                fingerprint: fp.to_owned(),
                key_type: weneed_config_adapter::CertKeyType::P256,
                names: Vec::new(),
            },
        )
    }

    #[cfg(test)]
    pub fn schedule_path_for_test(&self) -> Result<PathBuf> {
        let head = self.current()?.ok_or(Fault::Changed)?;
        Ok(self.slot_path(head.active.slot, "renewal"))
    }

    #[cfg(test)]
    pub fn publish_peer(&self, chain: &str, key: &str, meta: &Metadata) -> Result<()> {
        // A peer already has its result. Model just its guarded commit,
        // including a publication racing a CA response in another worker.
        let stop = CancellationToken::new();
        let now = crate::cert_crypto::now_unix_secs();
        let _guard = Guard::storage(&self.root)?;
        self.reconcile_locked(now, &stop)?;
        let head = self.current()?;
        self.install(
            head.as_ref(),
            &material::Material::new(chain, key),
            meta,
            now,
            &stop,
            None,
        )?;
        Ok(())
    }

    /// A missing managed directory can only contain legacy data. Recheck for
    /// a managed selection before returning, including during a concurrent import.
    pub fn inspect(&self, now: u64) -> Result<Option<Active>> {
        let guard = Guard::inspect(&self.root)?;
        if guard.is_some() {
            return self.read_selected(now);
        }
        let legacy = Legacy::read(self.directory, &self.owner, now)?;
        if let Some(_guard) = Guard::inspect(&self.root)? {
            return self.read_selected(now);
        }
        Ok(legacy
            .map(|source| source.active)
            .filter(|active| usable(&active.meta, self.current_time(now))))
    }

    fn read_selected(&self, now: u64) -> Result<Option<Active>> {
        if let Some(head) = self.current()? {
            if head.activated_at.is_none() {
                return Err(Fault::Unconfirmed);
            }
            let active = self.read_active(&head.active)?;
            return Ok(usable(&active.meta, self.current_time(now)).then_some(active));
        }
        self.check_absent()?;
        let Some(mut source) = Legacy::read(self.directory, &self.owner, now)? else {
            return Ok(None);
        };
        self.apply_replacement(&mut source.active.meta)?;
        Ok(usable(&source.active.meta, self.current_time(now)).then_some(source.active))
    }

    /// Called only after activation. Storage exclusion is released before
    /// any CA call, wait for issuance, retry or sleep.
    pub fn reconcile(&self, now: u64, stop: &CancellationToken) -> Result<Snapshot> {
        let _permission = self.access(stop)?;
        let _storage = Guard::storage(&self.root)?;
        self.reconcile_locked(now, stop)
    }

    fn reconcile_locked(&self, now: u64, stop: &CancellationToken) -> Result<Snapshot> {
        authorized(stop)?;
        self.resume(now, stop)?;
        let mut head = self.current()?;
        if head.is_none() {
            self.check_absent()?;
            if let Some((legacy, evidence)) = retention::import(self, now)? {
                self.install(
                    None,
                    &legacy.material,
                    &legacy.active.meta,
                    now,
                    stop,
                    evidence,
                )?;
                head = self.current()?;
            }
        }
        let snapshot = self.snapshot(head.as_ref(), now)?;
        if let Some(head) = head.as_ref()
            && snapshot.active.is_some()
        {
            // The read-back includes the selected key, chain and schedule.
            // Retention is best effort and never turns success into a new order.
            head.maintain_originals(self, stop);
        }
        Ok(snapshot)
    }

    fn snapshot(&self, head: Option<&Manifest>, now: u64) -> Result<Snapshot> {
        let Some(head) = head else {
            return Ok(Snapshot {
                epoch: None,
                active: None,
            });
        };
        let mut active = self.verified(&head.active)?;
        if self.read_schedule(&head.active, &mut active.meta)? {
            // Repair only from the selected, validated issuance receipt.
            // Do not import a renewal window from an unbound sidecar.
            self.write_schedule(&head.active, &active.meta)?;
        }
        Ok(Snapshot {
            epoch: Some(head.active.id),
            active: usable(&active.meta, self.current_time(now)).then_some(active),
        })
    }

    pub fn acquire(&self, now: u64, stop: &CancellationToken) -> Result<Issuance<'_>> {
        let _permission = self.access(stop)?;
        let lease = Guard::issue(&self.root)?;
        let _storage = Guard::storage(&self.root)?;
        let snapshot = self.reconcile_locked(now, stop)?;
        // A deferred retirement may occupy the last staging slot. Recover
        // and serve the selected certificate, but never order without space.
        self.staging_slot(self.current()?.as_ref())?;
        #[cfg(test)]
        tests::checkpoint("lease-acquired");
        Ok(Issuance {
            store: self,
            _lease: lease,
            snapshot,
        })
    }
}

/// This is the sole authority to publish the result of an issuance. It
/// captures the pre-request certificate epoch, not a mutable ARI schedule.
pub(super) struct Issuance<'a> {
    store: &'a Store<'a>,
    _lease: Guard,
    pub snapshot: Snapshot,
}

pub(super) struct Publication {
    pub active: Active,
    pub adopted: bool,
}

/// A single synchronous check under the host's publication authority.
/// The transport discards this permit before returning a pending write.
pub(super) struct DispatchPermit<'a> {
    _access: Option<std::sync::RwLockReadGuard<'a, ()>>,
}

impl Issuance<'_> {
    pub fn request_permit(
        &self,
        stop: &CancellationToken,
        due: impl FnOnce(u64) -> bool,
    ) -> Option<DispatchPermit<'_>> {
        let access = self.store.access(stop).ok()?;
        let now = self
            .store
            .registry
            .map_or_else(crate::cert_crypto::now_unix_secs, |live| {
                live.ntp_clock().now_unix_secs()
            });
        due(now).then_some(DispatchPermit { _access: access })
    }

    /// Keep the downloaded material and the original issuance lease while
    /// a local reader finishes. Recheck the epoch, clock and authority on
    /// every attempt. Do not replay an uncertain rename or a failed write.
    pub async fn commit_download(
        &self,
        chain: &str,
        key: &str,
        meta: &Metadata,
        now: u64,
        stop: &CancellationToken,
    ) -> Result<Publication> {
        use std::time::Duration;
        use tokio::time::{Instant, sleep_until};

        let deadline = Instant::now() + Duration::from_secs(2);
        let mut delay = Duration::from_millis(25);
        loop {
            let current = self.store.current_time(now);
            match self.commit(chain, key, meta, current, stop) {
                Err(Fault::Busy) => {}
                result => return result,
            }
            #[cfg(test)]
            tests::checkpoint("storage-busy");
            let wake = Instant::now() + delay;
            if wake >= deadline {
                return Err(Fault::Busy);
            }
            let retired = async {
                if let Some(live) = self.store.registry {
                    live.issuance.retired().await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! {
                biased;
                () = stop.cancelled() => return Err(Fault::Cancelled),
                () = retired => return Err(Fault::Cancelled),
                () = sleep_until(wake) => {}
            }
            if Instant::now() >= deadline {
                return Err(Fault::Busy);
            }
            delay = (delay * 2).min(Duration::from_millis(250));
        }
    }

    pub fn commit(
        &self,
        chain: &str,
        key: &str,
        meta: &Metadata,
        now: u64,
        stop: &CancellationToken,
    ) -> Result<Publication> {
        let _permission = self.store.access(stop)?;
        let _storage = Guard::storage(&self.store.root)?;
        let current = self.store.reconcile_locked(now, stop)?;
        if current.epoch != self.snapshot.epoch {
            let active = current.active.ok_or(Fault::Changed)?;
            return Ok(Publication {
                active,
                adopted: true,
            });
        }
        let head = self.store.current()?;
        let material = material::Material::new(chain, key);
        let active = self
            .store
            .install(head.as_ref(), &material, meta, now, stop, None)?;
        Ok(Publication {
            active,
            adopted: false,
        })
    }
}

#[cfg(test)]
mod tests;
