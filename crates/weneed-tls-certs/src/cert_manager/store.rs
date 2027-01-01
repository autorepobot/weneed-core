// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use aws_lc_rs::digest::{self, SHA256};
use rustls::sign::CertifiedKey;
use weneed_config_adapter::{
    AcmeIdentifierPlan, DomainPatternPlan, NativeAcmePlan, NativeCloudflareOriginCaPlan,
    PersistedCertMetadataWire, TlsMaterial,
};

use super::generation::{Active, Fault, Snapshot, Store, usable};
#[cfg(test)]
use crate::cert_crypto::now_unix_secs_with_clock;
use crate::cert_crypto::sha256_hex;
use crate::live_reload::LiveReloadRegistry;
use crate::raw_tls_config::{CERTIFICATE_FILE_LIMIT, PRIVATE_KEY_FILE_LIMIT, read_material};
#[cfg(test)]
use weneed_config_adapter::serialize_persisted_cert_metadata_json;
use weneed_reality_server_flight::CancellationToken;

pub(super) const CERT_HTTP_TIMEOUT: Duration = Duration::from_secs(30);
pub(super) const ARI_DEFAULT_POLL_SECS: u64 = 6 * 3600;
pub(super) const OCSP_DEFAULT_REFRESH_SECS: u64 = 3600;

pub(super) static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub(super) fn read_tls_material_text(mat: &TlsMaterial, limit: usize) -> Result<String, String> {
    let bytes = match mat {
        TlsMaterial::Inline(p) => zeroize::Zeroizing::new(p.as_bytes().to_vec()),
        TlsMaterial::File(path) => read_material(path, limit)
            .map_err(|err| format!("failed to read TLS material: {err}"))?,
    };
    String::from_utf8(bytes.to_vec()).map_err(|_| "TLS material is not UTF-8 PEM".to_owned())
}

pub(super) fn hash_tls_material_pair(cert: &TlsMaterial, key: &TlsMaterial) -> [u8; 32] {
    let mut ctx = digest::Context::new(&SHA256);
    for (tag, mat, lim) in [
        (b"C" as &[u8], cert, CERTIFICATE_FILE_LIMIT),
        (b"K" as &[u8], key, PRIVATE_KEY_FILE_LIMIT),
    ] {
        ctx.update(tag);
        match mat {
            TlsMaterial::Inline(s) => {
                ctx.update(b"P");
                ctx.update(s.as_bytes());
            }
            TlsMaterial::File(path) => {
                ctx.update(b"F");
                match read_material(path, lim) {
                    Ok(bytes) => ctx.update(&bytes),
                    Err(_) => ctx.update(b"<ERR>"),
                }
            }
        }
    }
    ctx.finish().as_ref().try_into().unwrap_or([0u8; 32])
}

pub(super) fn atomic_write_bytes(path: &Path, content: &[u8]) -> Result<(), String> {
    atomic_write_bytes_inner(path, content, false)
}

pub(super) fn atomic_write_private_key(path: &Path, content: &[u8]) -> Result<(), String> {
    atomic_write_bytes_inner(path, content, true)
}

fn atomic_write_bytes_inner(
    path: &Path,
    content: &[u8],
    restricted_mode: bool,
) -> Result<(), String> {
    let parent = path.parent().ok_or("certificate path has no parent")?;
    let (tmp_path, file) = create_temporary(parent, restricted_mode)?;
    finish_atomic_write(path, &tmp_path, file, content, restricted_mode)
}

fn create_temporary(
    directory: &Path,
    private: bool,
) -> Result<(std::path::PathBuf, std::fs::File), String> {
    std::fs::create_dir_all(directory)
        .map_err(|e| format!("failed creating certificate directory: {e}"))?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let kind = if private { "key" } else { "data" };
    let pid = std::process::id();
    for _ in 0..64 {
        let id = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = directory.join(format!(".weneed-{kind}-{pid}-{id}.tmp"));
        match options.open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("failed creating certificate temporary file: {e}")),
        }
    }
    Err("could not allocate a unique certificate temporary file".to_owned())
}

fn finish_atomic_write(
    path: &Path,
    tmp_path: &Path,
    mut file: std::fs::File,
    content: &[u8],
    private: bool,
) -> Result<(), String> {
    use std::io::Write;

    let kind = if private {
        "private key"
    } else {
        "certificate data"
    };
    let prepared = (|| {
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("failed restricting temporary key permissions: {e}"))?;
        }
        file.write_all(content)
            .map_err(|e| format!("failed writing temporary {kind}: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("failed syncing temporary {kind}: {e}"))
    })();
    drop(file);

    // A failed rename must never be retried by removing the live file.
    let result = prepared.and_then(|()| {
        std::fs::rename(tmp_path, path).map_err(|e| format!("failed atomic rename: {e}"))
    });
    if let Err(error) = &result
        && let Err(cleanup) = std::fs::remove_file(tmp_path)
        && cleanup.kind() != std::io::ErrorKind::NotFound
    {
        return Err(format!("{error}; temporary file cleanup failed: {cleanup}"));
    }
    result
}

pub(super) fn ensure_writable_dir(dir: &Path) -> Result<(), String> {
    use std::io::Write;

    let (probe, mut file) = create_temporary(dir, false)?;
    // This disposable probe tests write access, not crash durability.
    let result = file
        .write_all(b"ok")
        .map_err(|e| format!("certificate dataDir is not writable: {e}"))
        .and_then(|()| {
            file.try_lock()
                .map_err(|_| "certificate dataDir requires local file locking".to_owned())
        });
    drop(file);
    if let Err(e) = std::fs::remove_file(probe)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        weneed_platform_net::log_runtime::emit_global_runtime_warn(
            "certificates",
            "Could not remove the certificate directory write probe",
        );
    }
    result
}

// ---------- Dynamic Issued Provider Slot (Cloudflare Origin CA / ACME) ----------

pub struct DynamicCertSlot {
    pub(super) tag: Box<str>,
    pub(super) key: RwLock<Option<Arc<CertifiedKey>>>,
    pub(super) meta: RwLock<Option<PersistedCertMetadataWire>>,
    pub(super) ocsp_stapling: bool,
    pub(super) notify_update: Arc<tokio::sync::Notify>,
}

impl DynamicCertSlot {
    pub(super) fn new(tag: Box<str>, ocsp_stapling: bool) -> Self {
        Self {
            tag,
            key: RwLock::new(None),
            meta: RwLock::new(None),
            ocsp_stapling,
            notify_update: Arc::new(tokio::sync::Notify::new()),
        }
    }

    pub(super) fn prepare(
        &self,
        store: &Store<'_>,
        clock: &weneed_platform_net::NtpClock,
    ) -> Result<(), String> {
        match store.inspect(clock.now_unix_secs()) {
            Ok(Some(active)) if usable(&active.meta, clock.now_unix_secs()) => {
                *self
                    .key
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                    Some(Arc::new(active.key));
                self.update_metadata(active.meta);
            }
            Err(Fault::Lock) => return Err(Fault::Lock.to_string()),
            // A transient error is not proof of absence. The activated
            // worker must reconcile successfully before it can issue.
            Ok(_) | Err(_) => {}
        }
        Ok(())
    }

    pub(super) fn metadata(&self) -> Option<PersistedCertMetadataWire> {
        self.meta
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(super) fn update_metadata(&self, meta: PersistedCertMetadataWire) {
        *self
            .meta
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(meta);
    }

    pub(super) fn adopt_snapshot(
        &self,
        snapshot: &mut Snapshot,
        live: &LiveReloadRegistry,
        stop: &CancellationToken,
    ) -> Result<bool, Fault> {
        let Some(active) = snapshot.active.take() else {
            return Ok(false);
        };
        if self
            .current()
            .is_some_and(|current| current.cert == active.key.cert)
        {
            // Do not discard an unsaved in-memory retry, or advance the
            // session generation just because ARI state changed.
            if let Some(id) = active.meta.ari_cert_id.as_ref()
                && active.meta.ari_last_replaced_cert_id.as_ref() == Some(id)
                && let Some(mut local) = self.metadata()
                && local.ari_cert_id.as_ref() == Some(id)
                && local.ari_last_replaced_cert_id.as_ref() != Some(id)
            {
                local.ari_last_replaced_cert_id = Some(id.clone());
                self.update_metadata(local);
            }
            return Ok(false);
        }
        self.publish(active, live, stop)?;
        Ok(true)
    }

    pub(super) fn current(&self) -> Option<Arc<CertifiedKey>> {
        self.key
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    #[cfg(test)]
    pub(super) fn set_certified_key(
        &self,
        key: CertifiedKey,
        meta: PersistedCertMetadataWire,
        live_reload: &LiveReloadRegistry,
    ) {
        self.publish(Active { key, meta }, live_reload, &CancellationToken::new())
            .expect("publish a valid test identity");
    }

    pub(super) fn publish(
        &self,
        active: Active,
        live_reload: &LiveReloadRegistry,
        stop: &CancellationToken,
    ) -> Result<(), Fault> {
        let permission = live_reload.issuance.permission().ok_or(Fault::Cancelled)?;
        let Active { key: mut ck, meta } = active;
        ck.ocsp = None;
        let mut key = self
            .key
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if stop.is_cancelled() {
            return Err(Fault::Cancelled);
        }
        if !usable(&meta, live_reload.ntp_clock().now_unix_secs()) {
            return Err(Fault::ValidityChanged);
        }
        *key = Some(Arc::new(ck));
        *self
            .meta
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(meta);
        let generation = live_reload.advance_server_cert_generation();
        drop(key);
        drop(permission);
        live_reload.emit_cert_reload(&self.tag, generation);
        self.notify_update.notify_waiters();
        Ok(())
    }

    #[must_use]
    pub(super) fn set_ocsp_if_current(
        &self,
        expected: &Arc<CertifiedKey>,
        ocsp: Option<Vec<u8>>,
        live_reload: &LiveReloadRegistry,
    ) -> bool {
        let mut key = self
            .key
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(current) = key.as_mut() else {
            return false;
        };
        if !Arc::ptr_eq(current, expected) {
            return false;
        }
        if current.ocsp == ocsp {
            return true;
        }
        Arc::make_mut(current).ocsp = ocsp;
        let generation = live_reload.advance_server_cert_generation();
        drop(key);
        live_reload.emit_cert_reload(&self.tag, generation);
        true
    }
}

// ---------- Warm Persistence ----------

pub(super) fn fingerprint_cf(plan: &NativeCloudflareOriginCaPlan) -> String {
    let mut parts: Vec<String> = plan
        .domains
        .iter()
        .map(DomainPatternPlan::as_pattern_string)
        .collect();
    parts.sort();
    parts.push(format!("{:?}", plan.key_type));
    parts.push(plan.validity_days.to_string());
    sha256_hex(parts.join("|").as_bytes())
}

pub(super) fn fingerprint_acme(plan: &NativeAcmePlan) -> String {
    let mut parts: Vec<String> = plan
        .domains
        .iter()
        .map(AcmeIdentifierPlan::as_display_string)
        .collect();
    parts.sort();
    parts.push(format!("default={}", plan.default_server_name));
    parts.push(plan.ca.directory_url().to_owned());
    parts.push(format!("{:?}", plan.key_type));
    parts.push(plan.profile.to_string());
    sha256_hex(parts.join("|").as_bytes())
}

#[cfg(test)]
pub(super) fn load_warm_cert(
    data_dir: &Path,
    expected_fp: &str,
    ntp_clock: Option<&Arc<weneed_platform_net::NtpClock>>,
) -> Option<(CertifiedKey, PersistedCertMetadataWire)> {
    let active = Store::fixture(data_dir, expected_fp)
        .inspect(now_unix_secs_with_clock(ntp_clock))
        .ok()??;
    Some((active.key, active.meta))
}

#[cfg(test)]
pub(super) fn persist_issued_cert(
    data_dir: &Path,
    chain_pem: &str,
    key_pem: &str,
    meta: &PersistedCertMetadataWire,
) -> Result<(), String> {
    Store::fixture(data_dir, &meta.domains_fingerprint)
        .publish_peer(chain_pem, key_pem, meta)
        .map_err(|error| error.to_string())
}

// Static file watchers and pre-upgrade layouts do not use the managed index.
#[cfg(test)]
pub(super) fn write_flat_fixture(
    data_dir: &Path,
    chain_pem: &str,
    key_pem: &str,
    meta: &PersistedCertMetadataWire,
) -> Result<(), String> {
    let meta_json = serialize_persisted_cert_metadata_json(meta)?;
    atomic_write_private_key(&data_dir.join("cert.key"), key_pem.as_bytes())?;
    atomic_write_bytes(&data_dir.join("cert.pem"), chain_pem.as_bytes())?;
    atomic_write_bytes(&data_dir.join("cert.meta.json"), meta_json.as_bytes())?;
    Ok(())
}

#[cfg(test)]
#[path = "../unit_tests/ocsp_publication_tests.rs"]
mod ocsp_publication_tests;

#[cfg(test)]
#[path = "../unit_tests/certificate_file_tests.rs"]
mod certificate_file_tests;
