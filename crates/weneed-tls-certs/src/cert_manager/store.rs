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
    PersistedCertMetadataWire, TlsMaterial, parse_persisted_cert_metadata_json,
    serialize_persisted_cert_metadata_json,
};

use crate::cert_crypto::{ManagedSigningKey, cert_validity_unix, now_unix_secs_with_clock, sha256_hex};
use crate::live_reload::LiveReloadRegistry;
use crate::raw_tls_config::{CERTIFICATE_FILE_LIMIT, PRIVATE_KEY_FILE_LIMIT, certificates, read_material};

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
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed creating parent directory: {e}"))?;
    }
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("cert");
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{pid}.{nanos}.{seq}"));
    {
        #[cfg(unix)]
        let mut f = {
            use std::os::unix::fs::OpenOptionsExt as _;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            if restricted_mode {
                opts.mode(0o600);
            }
            opts.open(&tmp_path)
                .map_err(|e| format!("failed creating temp file: {e}"))?
        };
        #[cfg(not(unix))]
        let mut f = {
            let _ = restricted_mode;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .map_err(|e| format!("failed creating temp file: {e}"))?
        };
        std::io::Write::write_all(&mut f, content)
            .map_err(|e| format!("failed writing temp file: {e}"))?;
        let _ = f.sync_all();
    }
    #[cfg(unix)]
    if restricted_mode {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("failed setting 0600 permissions on private key temp file: {e}"))?;
    }
    match std::fs::rename(&tmp_path, path) {
        Ok(()) => Ok(()),
        Err(first_err) => {
            if path.exists() {
                let _ = std::fs::remove_file(path);
                if std::fs::rename(&tmp_path, path).is_ok() {
                    return Ok(());
                }
            }
            let _ = std::fs::remove_file(&tmp_path);
            Err(format!("failed atomic rename: {first_err}"))
        }
    }
}

pub(super) fn ensure_writable_dir(dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("failed to create certificate dataDir: {e}"))?;
    let probe = dir.join(format!(".write-probe-{}", std::process::id()));
    std::fs::write(&probe, b"ok")
        .map_err(|e| format!("certificate dataDir is not writable: {e}"))?;
    let _ = std::fs::remove_file(&probe);
    Ok(())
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

    pub(super) fn current(&self) -> Option<Arc<CertifiedKey>> {
        self.key
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(super) fn set_certified_key(
        &self,
        mut ck: CertifiedKey,
        meta: PersistedCertMetadataWire,
        live_reload: &LiveReloadRegistry,
    ) {
        ck.ocsp = None;
        let mut key = self
            .key
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *key = Some(Arc::new(ck));
        *self
            .meta
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(meta);
        let generation = live_reload.advance_server_cert_generation();
        drop(key);
        live_reload.emit_cert_reload(&self.tag, generation);
        self.notify_update.notify_waiters();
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

pub(super) fn load_warm_cert(
    data_dir: &Path,
    expected_fp: &str,
    ntp_clock: Option<&Arc<weneed_platform_net::NtpClock>>,
) -> Option<(CertifiedKey, PersistedCertMetadataWire)> {
    let cert_path = data_dir.join("cert.pem");
    let key_path = data_dir.join("cert.key");
    let meta_path = data_dir.join("cert.meta.json");

    let cert_bytes = std::fs::read(&cert_path).ok()?;
    let key_str = std::fs::read_to_string(&key_path).ok()?;
    let meta_str = std::fs::read_to_string(&meta_path).ok()?;
    let meta = parse_persisted_cert_metadata_json(&meta_str).ok()?;
    if meta.domains_fingerprint != expected_fp {
        return None;
    }
    let chain = certificates(&cert_bytes, 16).ok()?;
    let leaf = chain.first()?;
    let (_, na) = cert_validity_unix(leaf.as_ref())?;
    let now = now_unix_secs_with_clock(ntp_clock);
    if now + 60 >= na {
        return None;
    }
    let key = ManagedSigningKey::from_pem_str(&key_str).ok()?;
    let signing_key = key.to_rustls_signing_key().ok()?;
    let ck = CertifiedKey::new(chain, signing_key);
    ck.keys_match().ok()?;
    Some((ck, meta))
}

pub(super) fn persist_issued_cert(
    data_dir: &Path,
    chain_pem: &str,
    key_pem: &str,
    meta: &PersistedCertMetadataWire,
) -> Result<(), String> {
    atomic_write_private_key(&data_dir.join("cert.key"), key_pem.as_bytes())?;
    atomic_write_bytes(&data_dir.join("cert.pem"), chain_pem.as_bytes())?;
    let meta_json = serialize_persisted_cert_metadata_json(meta)?;
    atomic_write_bytes(&data_dir.join("cert.meta.json"), meta_json.as_bytes())?;
    Ok(())
}

#[cfg(test)]
#[path = "../unit_tests/ocsp_publication_tests.rs"]
mod ocsp_publication_tests;
