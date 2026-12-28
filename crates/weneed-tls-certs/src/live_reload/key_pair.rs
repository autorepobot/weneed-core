// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Publish a complete key pair and its session generation together.
//! Fingerprints and parsing use the same bounded bytes.
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use aws_lc_rs::digest::{Context, SHA256};
use rustls::crypto::CryptoProvider;
use rustls::sign::CertifiedKey;
use tokio::sync::Notify;
use weneed_config_adapter::StaticTlsMaterial;
use zeroize::Zeroizing;

use super::{LiveReloadRegistry, finish_sha256};
use crate::raw_tls_config::{
    CERTIFICATE_FILE_LIMIT, PRIVATE_KEY_FILE_LIMIT, RawTlsConfigError, certified_key_from_pem,
    static_material,
};

struct Snapshot {
    cert: Zeroizing<Vec<u8>>,
    key: Zeroizing<Vec<u8>>,
    fingerprint: [u8; 32],
}

impl Snapshot {
    fn read(material: &StaticTlsMaterial) -> Result<Self, RawTlsConfigError> {
        let cert = static_material(material.certificate(), CERTIFICATE_FILE_LIMIT)?;
        let key = static_material(material.key(), PRIVATE_KEY_FILE_LIMIT)?;
        let mut hash = Context::new(&SHA256);
        for bytes in [&cert, &key] {
            hash.update(&(bytes.len() as u64).to_be_bytes());
            hash.update(bytes);
        }
        Ok(Self {
            cert,
            key,
            fingerprint: finish_sha256(hash),
        })
    }

    fn parse(&self, provider: &CryptoProvider) -> Result<CertifiedKey, RawTlsConfigError> {
        certified_key_from_pem(&self.cert, &self.key, false, provider)
    }
}

struct Observation {
    active: [u8; 32],
    last_read: Option<[u8; 32]>,
}

#[derive(Clone, Copy)]
pub(super) enum Role {
    Server,
    Client,
}

pub(super) struct ReloadableKeyPair {
    material: Arc<StaticTlsMaterial>,
    provider: Arc<CryptoProvider>,
    key: RwLock<Arc<CertifiedKey>>,
    generation: Arc<AtomicU64>,
    cert_reload_gen: AtomicU64,
    cert_reloaded: Arc<Notify>,
    observation: Mutex<Observation>,
}

impl ReloadableKeyPair {
    pub(super) fn new(
        material: Arc<StaticTlsMaterial>,
        provider: Arc<CryptoProvider>,
    ) -> Result<Self, RawTlsConfigError> {
        let snapshot = Snapshot::read(&material)?;
        let certified = snapshot.parse(&provider)?;
        Ok(Self {
            material,
            provider,
            key: RwLock::new(Arc::new(certified)),
            generation: Arc::new(AtomicU64::new(1)),
            cert_reload_gen: AtomicU64::new(1),
            cert_reloaded: Arc::new(Notify::new()),
            observation: Mutex::new(Observation {
                active: snapshot.fingerprint,
                last_read: Some(snapshot.fingerprint),
            }),
        })
    }

    pub(super) fn current(&self) -> Arc<CertifiedKey> {
        self.key
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(super) fn generation(&self) -> &Arc<AtomicU64> {
        &self.generation
    }

    pub(super) fn cert_generation(&self) -> u64 {
        self.cert_reload_gen.load(Ordering::Acquire)
    }

    pub(super) fn reloaded(&self) -> Arc<Notify> {
        Arc::clone(&self.cert_reloaded)
    }

    pub(super) fn set_ocsp(
        &self,
        expected: Option<&Arc<CertifiedKey>>,
        registry: Option<&LiveReloadRegistry>,
        ocsp: Option<Vec<u8>>,
    ) -> bool {
        let mut current = self
            .key
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if expected.is_some_and(|key| !Arc::ptr_eq(&current, key)) {
            return false;
        }
        if current.ocsp == ocsp {
            return true;
        }
        Arc::make_mut(&mut current).ocsp = ocsp;
        self.generation.fetch_add(1, Ordering::AcqRel);
        let event = registry.map(|reg| (reg, reg.advance_server_cert_generation()));
        drop(current);
        if let Some((reg, generation)) = event {
            reg.emit_cert_reload("ocsp", generation);
        }
        true
    }

    pub(super) fn poll(&self, registry: &LiveReloadRegistry, role: Role) -> Option<bool> {
        // Serialize polls, not readers. A slow read may not overwrite a later
        // publication. Repeated failures count once, and restoring the active
        // bytes after a bad edit retains the active key, staple and sessions.
        let mut observed = self
            .observation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Ok(snapshot) = Snapshot::read(&self.material) else {
            return observed.last_read.take().map(|_| false);
        };
        if observed.last_read.replace(snapshot.fingerprint) == Some(snapshot.fingerprint)
            || snapshot.fingerprint == observed.active
        {
            return None;
        }
        let Ok(certified) = snapshot.parse(&self.provider) else {
            return Some(false);
        };

        let mut key = self
            .key
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *key = Arc::new(certified);
        observed.active = snapshot.fingerprint;
        let local = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        self.cert_reload_gen.fetch_add(1, Ordering::AcqRel);
        let (label, generation) = match role {
            Role::Server => ("serverCert", registry.advance_server_cert_generation()),
            Role::Client => {
                registry.tls_auth_gen.fetch_add(1, Ordering::AcqRel);
                ("clientCert", local)
            }
        };
        drop(key);
        drop(observed);
        self.cert_reloaded.notify_waiters();
        registry.emit_cert_reload(label, generation);
        Some(true)
    }
}
