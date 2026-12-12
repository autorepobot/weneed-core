// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fs::File;
use std::io::Read;
use std::path::Path;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use weneed_config_adapter::TlsMaterial;
use zeroize::Zeroizing;

use super::RawTlsConfigError;

pub const CERTIFICATE_FILE_LIMIT: usize = 1024 * 1024;
pub const PRIVATE_KEY_FILE_LIMIT: usize = 64 * 1024;
pub(super) const CHAIN_LIMIT: usize = 16;
pub(super) const ROOT_LIMIT: usize = 128;

/// Reads up to `max` PEM-encoded CA certificates from `source`.
///
/// # Errors
///
/// Returns [`RawTlsConfigError`] if reading the material fails, exceeds byte or
/// certificate limits, or contains malformed PEM.
pub fn read_ca_certificates(source: &TlsMaterial, max: usize) -> Result<Vec<CertificateDer<'static>>, RawTlsConfigError> {
    certificates(&static_material(source, CERTIFICATE_FILE_LIMIT)?, max)
}

/// Loads and validates a client certificate chain and matching private key.
///
/// # Errors
///
/// Returns [`RawTlsConfigError`] if reading, parsing, or key-match validation fails.
pub fn load_client_identity(
    material: &weneed_config_adapter::StaticTlsMaterial,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), RawTlsConfigError> {
    let cert_pem = static_material(material.certificate(), CERTIFICATE_FILE_LIMIT)?;
    let chain = certificates(&cert_pem, CHAIN_LIMIT)?;
    for cert in &chain {
        rustls::server::ParsedCertificate::try_from(cert)
            .map_err(|_| RawTlsConfigError::InvalidCertificate)?;
    }
    let key_pem = static_material(material.key(), PRIVATE_KEY_FILE_LIMIT)?;
    let key = PrivateKeyDer::from_pem_slice(&key_pem)
        .map_err(|_| RawTlsConfigError::InvalidPrivateKey)?;
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let signing_key = provider
        .key_provider
        .load_private_key(key.clone_key())
        .map_err(|_| RawTlsConfigError::InvalidPrivateKey)?;
    rustls::sign::CertifiedKey::new(chain.clone(), signing_key)
        .keys_match()
        .map_err(|_| RawTlsConfigError::CertificateKeyMismatch)?;
    Ok((chain, key))
}

/// Loads inline or file-backed TLS material enforcing `limit` bytes.
///
/// # Errors
///
/// Returns [`RawTlsConfigError`] if the material is empty, exceeds `limit`, or
/// cannot be read.
pub fn static_material(
    material: &TlsMaterial,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, RawTlsConfigError> {
    match material {
        TlsMaterial::File(path) => read_material(path, limit),
        TlsMaterial::Inline(pem) if pem.len() > limit => Err(RawTlsConfigError::MaterialLimit),
        TlsMaterial::Inline(pem) if pem.is_empty() => Err(RawTlsConfigError::EmptyMaterial),
        TlsMaterial::Inline(pem) => Ok(Zeroizing::new(pem.as_bytes().to_vec())),
    }
}

/// Reads a bounded local regular file containing TLS certificate/key material.
///
/// # Errors
///
/// Returns [`RawTlsConfigError`] if the path is invalid, non-regular, empty,
/// unreadable, or exceeds `limit` bytes.
pub fn read_material(path: &str, limit: usize) -> Result<Zeroizing<Vec<u8>>, RawTlsConfigError> {
    // Reject explicit remote/device namespaces before any filesystem query.
    if !supported_material_path(path) {
        return Err(RawTlsConfigError::InvalidMaterialPath);
    }
    // Check before open as well: opening a named pipe/device can itself block.
    let metadata = std::fs::metadata(path).map_err(|_| RawTlsConfigError::MaterialRead)?;
    if !metadata.is_file() {
        return Err(RawTlsConfigError::InvalidMaterialPath);
    }
    if metadata.len() > limit as u64 {
        return Err(RawTlsConfigError::MaterialLimit);
    }
    let file = File::open(path).map_err(|_| RawTlsConfigError::MaterialRead)?;
    let metadata = file
        .metadata()
        .map_err(|_| RawTlsConfigError::MaterialRead)?;
    if !metadata.is_file() {
        return Err(RawTlsConfigError::InvalidMaterialPath);
    }
    if metadata.len() > limit as u64 {
        return Err(RawTlsConfigError::MaterialLimit);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| RawTlsConfigError::MaterialRead)?;
    if bytes.len() > limit {
        return Err(RawTlsConfigError::MaterialLimit);
    }
    if bytes.is_empty() {
        return Err(RawTlsConfigError::EmptyMaterial);
    }
    Ok(bytes)
}

// This checks syntax, not physical storage locality: the host supplies local
// files and owns drive mappings/reparse targets. Reads are byte-bounded; this
// function does not promise a filesystem I/O deadline or zero OS network I/O.
pub(super) fn supported_material_path(value: &str) -> bool {
    let path = Path::new(value);
    let base_ok = !value.contains('\0') && path.is_absolute();
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        base_ok
            && matches!(path.components().next(), Some(Component::Prefix(prefix))
                if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
    }
    #[cfg(not(windows))]
    {
        base_ok
    }
}

/// Parses up to `limit` PEM `CERTIFICATE` blocks strictly with no surrounding junk.
///
/// # Errors
///
/// Returns [`RawTlsConfigError`] if the PEM envelope is empty, malformed, or
/// exceeds `limit`.
pub fn certificates(
    pem: &[u8],
    limit: usize,
) -> Result<Vec<CertificateDer<'static>>, RawTlsConfigError> {
    let count = pem_sections(pem, "CERTIFICATE", limit)?;
    let certificates = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| RawTlsConfigError::MalformedPem)?;
    if count != certificates.len() {
        return Err(RawTlsConfigError::MalformedPem);
    }
    Ok(certificates)
}

// PEM decoders may skip foreign labels or outside text. Require only the exact
// accepted envelope before delegating base64/DER decoding to rustls pki_types.
/// Counts strict PEM blocks with the given `label`, enforcing `limit`.
///
/// # Errors
///
/// Returns [`RawTlsConfigError`] if the input is non-UTF-8, empty, exceeds
/// `limit`, or contains unexpected text or unterminated blocks.
pub fn pem_sections(pem: &[u8], label: &str, limit: usize) -> Result<usize, RawTlsConfigError> {
    let text = std::str::from_utf8(pem).map_err(|_| RawTlsConfigError::MalformedPem)?;
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut inside = false;
    let mut count = 0;
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        if !inside && line == begin {
            inside = true;
            count += 1;
            if count > limit {
                return Err(RawTlsConfigError::MaterialLimit);
            }
        } else if inside && line == end {
            inside = false;
        } else if !inside || line.starts_with("-----") {
            return Err(RawTlsConfigError::MalformedPem);
        }
    }
    if inside {
        return Err(RawTlsConfigError::MalformedPem);
    }
    if count == 0 {
        return Err(RawTlsConfigError::EmptyMaterial);
    }
    Ok(count)
}
