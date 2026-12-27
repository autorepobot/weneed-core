// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::borrow::Cow;
use std::fs;
use std::path::{Path, PathBuf};

use base64ct::{Base64, Encoding};
use serde_json::Value;

use crate::{ConfigError, ConfigWarning};

use super::certificates::material_path;
use super::rules::string;
use super::{JsonObject, invalid, optional_bool, optional_string, take_array};

const MAX_TRUST_DIR_ENTRIES: usize = 1024;
const MAX_CA_FILES_TOTAL_BYTES: u64 = 16 * 1024 * 1024;

/// Built-in root certificate store selected by `general.trust.store`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum NativeTrustStore {
    #[default]
    System,
    Mozilla,
    Chrome,
    SystemAndMozilla,
    SystemAndChrome,
    None,
}

/// Validated default certificate trust plan compiled from `general.trust`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NativeTrustPlan {
    store: NativeTrustStore,
    ca_cert_files: Box<[PathBuf]>,
    ca_cert_dirs: Box<[PathBuf]>,
    ca_certs: Box<[String]>,
    auto_reload: bool,
}

impl NativeTrustPlan {
    /// Selected built-in root trust store.
    #[must_use]
    pub const fn store(&self) -> NativeTrustStore {
        self.store
    }

    /// Validated additional CA PEM files.
    #[must_use]
    pub fn ca_cert_files(&self) -> &[PathBuf] {
        &self.ca_cert_files
    }

    /// Validated additional CA certificate directories.
    #[must_use]
    pub fn ca_cert_dirs(&self) -> &[PathBuf] {
        &self.ca_cert_dirs
    }

    /// Validated inline CA PEM strings.
    #[must_use]
    pub fn ca_certs(&self) -> &[String] {
        &self.ca_certs
    }

    /// Whether file/directory CA sources should be live-reloaded at runtime.
    #[must_use]
    pub const fn auto_reload(&self) -> bool {
        self.auto_reload
    }

    /// Deterministically encodes `general.trust` (root store, CA file contents,
    /// CA directory file contents, and inline PEM roots) for cache-identity digests.
    pub fn encode_identity(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"WENEED-GENERAL-TRUST-V1\0");
        out.push(match self.store {
            NativeTrustStore::System => 1,
            NativeTrustStore::Mozilla => 2,
            NativeTrustStore::Chrome => 3,
            NativeTrustStore::SystemAndMozilla => 4,
            NativeTrustStore::SystemAndChrome => 5,
            NativeTrustStore::None => 6,
        });
        crate::tls::encode_len(out, self.ca_cert_files.len());
        for path in &self.ca_cert_files {
            crate::tls::encode_ca_file_identity(path, out);
        }
        crate::tls::encode_len(out, self.ca_cert_dirs.len());
        for dir in &self.ca_cert_dirs {
            crate::tls::encode_ca_dir_identity(dir, out);
        }
        crate::tls::encode_len(out, self.ca_certs.len());
        for pem in &self.ca_certs {
            crate::tls::encode_len_str(out, pem);
        }
    }
}

pub(super) fn parse_trust_with_warnings(
    mut object: JsonObject,
    directory: Option<&Path>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<NativeTrustPlan, ConfigError> {
    let trust_path = object.path().to_owned();
    let store = match optional_string(&mut object, "store")?.as_deref() {
        None | Some("system") => NativeTrustStore::System,
        Some("mozilla") => NativeTrustStore::Mozilla,
        Some("chrome") => NativeTrustStore::Chrome,
        Some("systemAndMozilla") => NativeTrustStore::SystemAndMozilla,
        Some("systemAndChrome") => NativeTrustStore::SystemAndChrome,
        Some("none") => NativeTrustStore::None,
        Some(_) => {
            return Err(invalid(
                object.field_path("store"),
                "unsupported trust store",
            ));
        }
    };

    let mut total_certs = 0usize;

    let files_path = object.field_path("caCertFiles");
    let raw_files = take_array(&mut object, "caCertFiles")?;
    let mut ca_cert_files = Vec::with_capacity(raw_files.len());
    for (index, item) in raw_files.into_iter().enumerate() {
        let item_path = format!("{files_path}[{index}]");
        let resolved = resolve_trust_path(item, &item_path, directory)?;
        let text = read_limited_text(&resolved, &item_path)?;
        total_certs =
            total_certs.saturating_add(validate_pem_certificates_allow_empty(&text, &item_path)?);
        ca_cert_files.push(resolved);
    }

    let dirs_path = object.field_path("caCertDirs");
    let raw_dirs = take_array(&mut object, "caCertDirs")?;
    let mut ca_cert_dirs = Vec::with_capacity(raw_dirs.len());
    for (index, item) in raw_dirs.into_iter().enumerate() {
        let item_path = format!("{dirs_path}[{index}]");
        let resolved = resolve_trust_path(item, &item_path, directory)?;
        let meta = fs::metadata(&resolved)
            .map_err(|_| invalid(&item_path, "CA directory is unreadable"))?;
        if !meta.is_dir() {
            return Err(invalid(&item_path, "CA directory path is not a directory"));
        }
        total_certs = total_certs.saturating_add(scan_ca_dir(&resolved, &item_path, warnings)?);
        ca_cert_dirs.push(resolved);
    }

    let certs_path = object.field_path("caCerts");
    let raw_certs = take_array(&mut object, "caCerts")?;
    let mut ca_certs = Vec::with_capacity(raw_certs.len());
    for (index, item) in raw_certs.into_iter().enumerate() {
        let item_path = format!("{certs_path}[{index}]");
        let pem = string(item, &item_path)?;
        total_certs = total_certs.saturating_add(validate_pem_certificates(&pem, &item_path)?);
        ca_certs.push(pem);
    }

    let has_file_sources = !ca_cert_files.is_empty() || !ca_cert_dirs.is_empty();
    let reload_path = object.field_path("autoReload");
    let auto_reload = optional_bool(&mut object, "autoReload")?.unwrap_or(has_file_sources);
    if auto_reload && !has_file_sources {
        return Err(invalid(
            reload_path,
            "general.trust autoReload requires caCertFiles or caCertDirs",
        ));
    }
    object.finish()?;

    if store == NativeTrustStore::None && total_certs == 0 {
        return Err(invalid(
            trust_path,
            "general.trust store \"none\" requires at least one valid CA certificate",
        ));
    }

    Ok(NativeTrustPlan {
        store,
        ca_cert_files: ca_cert_files.into_boxed_slice(),
        ca_cert_dirs: ca_cert_dirs.into_boxed_slice(),
        ca_certs: ca_certs.into_boxed_slice(),
        auto_reload,
    })
}

fn resolve_trust_path(
    value: Value,
    path: &str,
    directory: Option<&Path>,
) -> Result<PathBuf, ConfigError> {
    let raw = string(value, path)?;
    material_path(&raw, path, directory).map(|resolved| PathBuf::from(resolved.as_ref()))
}

fn read_limited_text(path: &Path, config_path: &str) -> Result<String, ConfigError> {
    let meta = fs::metadata(path)
        .map_err(|_| invalid(config_path, "CA file is unreadable"))?;
    if !meta.is_file() {
        return Err(invalid(config_path, "CA file must be a regular file"));
    }
    if meta.len() > MAX_CA_FILES_TOTAL_BYTES {
        return Err(invalid(config_path, "CA file exceeds size limit"));
    }
    fs::read_to_string(path).map_err(|_| invalid(config_path, "failed to read CA file"))
}

/// Returns whether a directory entry filename is recognized as a CA certificate file:
/// standard extensions (`*.pem`, `*.crt`, `*.cer`) or Android / OpenSSL `c_rehash`
/// hash-named files (`<8-hex-digits>.<decimal-index>`, e.g. `9a5ba575.0`).
pub(super) fn is_trust_dir_cert_filename(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|ext| ext.to_str()) else {
        return false;
    };
    if ["pem", "crt", "cer"]
        .iter()
        .any(|expected| ext.eq_ignore_ascii_case(expected))
    {
        return true;
    }
    if !ext.is_empty()
        && ext.bytes().all(|b| b.is_ascii_digit())
        && let Some(stem) = path.file_stem().and_then(|stem| stem.to_str())
    {
        return stem.len() == 8 && stem.bytes().all(|b| b.is_ascii_hexdigit());
    }
    false
}

fn push_trust_warning(warnings: &mut Vec<ConfigWarning>, config_path: &str, message: String) {
    warnings.push(ConfigWarning {
        path: config_path.to_owned(),
        message: Cow::Owned(message),
    });
}

fn scan_ca_dir(
    dir: &Path,
    config_path: &str,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<usize, ConfigError> {
    let entries = fs::read_dir(dir)
        .map_err(|_| invalid(config_path, "failed to read CA directory"))?;
    let mut total = 0usize;
    for (index, entry) in entries.enumerate() {
        if index >= MAX_TRUST_DIR_ENTRIES {
            return Err(invalid(config_path, "CA directory exceeds entry limit"));
        }
        let Ok(entry) = entry else {
            push_trust_warning(
                warnings,
                config_path,
                format!("skipping unreadable entry in CA directory '{}'", dir.display()),
            );
            continue;
        };
        let path = entry.path();
        let Ok(meta) = fs::metadata(&path) else {
            push_trust_warning(
                warnings,
                config_path,
                format!("skipping unreadable CA directory entry '{}'", path.display()),
            );
            continue;
        };
        if meta.is_dir() {
            push_trust_warning(
                warnings,
                config_path,
                format!("skipping subdirectory '{}' in CA directory", path.display()),
            );
            continue;
        }
        if !meta.is_file() {
            push_trust_warning(
                warnings,
                config_path,
                format!("skipping non-regular file '{}' in CA directory", path.display()),
            );
            continue;
        }
        if !is_trust_dir_cert_filename(&path) {
            push_trust_warning(
                warnings,
                config_path,
                format!(
                    "skipping non-certificate filename '{}' in CA directory",
                    path.display()
                ),
            );
            continue;
        }
        if meta.len() > MAX_CA_FILES_TOTAL_BYTES {
            push_trust_warning(
                warnings,
                config_path,
                format!("skipping oversized CA directory entry '{}'", path.display()),
            );
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            push_trust_warning(
                warnings,
                config_path,
                format!("skipping unreadable CA directory entry '{}'", path.display()),
            );
            continue;
        };
        total = total.saturating_add(count_dir_entry_certs(&bytes, &path, config_path, warnings));
    }
    Ok(total)
}

fn count_dir_entry_certs(
    bytes: &[u8],
    entry_path: &Path,
    config_path: &str,
    warnings: &mut Vec<ConfigWarning>,
) -> usize {
    if bytes.is_empty() {
        push_trust_warning(
            warnings,
            config_path,
            format!("skipping empty CA directory entry '{}'", entry_path.display()),
        );
        return 0;
    }
    let mut count = 0usize;
    let mut saw_pem_error = false;
    if let Ok(text) = std::str::from_utf8(bytes) {
        let mut in_cert = false;
        let mut b64 = String::new();
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line == "-----BEGIN CERTIFICATE-----" {
                if in_cert {
                    saw_pem_error = true;
                }
                in_cert = true;
                b64.clear();
                continue;
            }
            if line == "-----END CERTIFICATE-----" {
                if in_cert {
                    in_cert = false;
                    if let Ok(der) = Base64::decode_vec(&b64)
                        && validate_x509_der(&der, config_path).is_ok()
                    {
                        count = count.saturating_add(1);
                    } else {
                        saw_pem_error = true;
                    }
                    b64.clear();
                } else {
                    saw_pem_error = true;
                }
                continue;
            }
            if in_cert {
                b64.extend(line.chars().filter(|ch| !ch.is_ascii_whitespace()));
            }
        }
        if in_cert {
            saw_pem_error = true;
        }
    }
    if saw_pem_error {
        push_trust_warning(
            warnings,
            config_path,
            format!(
                "skipping malformed PEM block in CA directory entry '{}'",
                entry_path.display()
            ),
        );
    }
    if count == 0 {
        if bytes.first() == Some(&0x30) && validate_x509_der(bytes, config_path).is_ok() {
            return 1;
        }
        if !saw_pem_error {
            push_trust_warning(
                warnings,
                config_path,
                format!(
                    "skipping plain non-PEM or invalid CA directory entry '{}'",
                    entry_path.display()
                ),
            );
        }
    }
    count
}

fn validate_pem_certificates_allow_empty(pem: &str, path: &str) -> Result<usize, ConfigError> {
    validate_pem_certificates_inner(pem, path, true)
}

pub(crate) fn validate_pem_certificates(pem: &str, path: &str) -> Result<usize, ConfigError> {
    validate_pem_certificates_inner(pem, path, false)
}

fn validate_pem_certificates_inner(
    pem: &str,
    path: &str,
    allow_empty: bool,
) -> Result<usize, ConfigError> {
    let mut count = 0usize;
    let mut in_cert = false;
    let mut b64 = String::new();

    for raw_line in pem.lines() {
        let line = raw_line.trim();
        if line == "-----BEGIN CERTIFICATE-----" {
            if in_cert {
                return Err(invalid(path, "nested PEM CERTIFICATE header"));
            }
            in_cert = true;
            b64.clear();
            continue;
        }
        if line == "-----END CERTIFICATE-----" {
            if !in_cert {
                return Err(invalid(path, "unexpected PEM CERTIFICATE footer"));
            }
            in_cert = false;
            let der = Base64::decode_vec(&b64)
                .map_err(|_| invalid(path, "invalid base64 inside PEM CERTIFICATE block"))?;
            validate_x509_der(&der, path)?;
            count += 1;
            continue;
        }
        if in_cert {
            b64.extend(line.chars().filter(|ch| !ch.is_ascii_whitespace()));
        } else if !line.is_empty() && (!allow_empty || !line.starts_with('#')) {
            return Err(invalid(path, "unexpected non-PEM text in CA certificate file"));
        }
    }

    if in_cert {
        return Err(invalid(path, "unterminated PEM CERTIFICATE block"));
    }
    if count == 0 && !allow_empty {
        return Err(invalid(path, "PEM text must contain at least one CERTIFICATE block"));
    }
    Ok(count)
}

fn validate_x509_der(der: &[u8], path: &str) -> Result<(), ConfigError> {
    let (tag, inner, rest) = read_der_tlv(der)
        .ok_or_else(|| invalid(path, "invalid X.509 DER certificate header"))?;
    if tag != 0x30 || !rest.is_empty() {
        return Err(invalid(path, "invalid X.509 DER outer SEQUENCE"));
    }
    let (tbs_tag, _, rest) = read_der_tlv(inner)
        .ok_or_else(|| invalid(path, "missing X.509 tbsCertificate"))?;
    let (alg_tag, _, rest) = read_der_tlv(rest)
        .ok_or_else(|| invalid(path, "missing X.509 signatureAlgorithm"))?;
    let (sig_tag, sig_body, rest) = read_der_tlv(rest)
        .ok_or_else(|| invalid(path, "missing X.509 signatureValue"))?;
    if tbs_tag != 0x30 || alg_tag != 0x30 || sig_tag != 0x03 || sig_body.is_empty() || !rest.is_empty() {
        return Err(invalid(path, "malformed X.509 DER certificate structure"));
    }
    Ok(())
}

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, after_tag) = input.split_first()?;
    let (&len_byte, mut rest) = after_tag.split_first()?;
    let len = if len_byte & 0x80 == 0 {
        usize::from(len_byte)
    } else {
        let octets = usize::from(len_byte & 0x7f);
        if octets == 0 || octets > 4 || rest.len() < octets {
            return None;
        }
        let (len_bytes, tail) = rest.split_at(octets);
        rest = tail;
        if len_bytes.first() == Some(&0) {
            return None;
        }
        let mut value = 0usize;
        for &b in len_bytes {
            value = (value << 8) | usize::from(b);
        }
        if value < 128 {
            return None;
        }
        value
    };
    if rest.len() < len {
        return None;
    }
    let (body, remaining) = rest.split_at(len);
    Some((tag, body, remaining))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn parse_trust_ca_cert_dirs_warns_on_subdir_empty_plain_text_and_corrupt_pem() {
        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "weneed-b03-trust-warn-{}-{uniq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir_all(dir.join("nested.pem")).unwrap();
        fs::write(dir.join("empty.pem"), b"").unwrap();
        fs::write(dir.join("plain.crt"), b"hello plain text\n").unwrap();
        fs::write(
            dir.join("corrupt.pem"),
            "-----BEGIN CERTIFICATE-----\n@@@invalid@@@\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        fs::write(dir.join("README.txt"), b"readme").unwrap();

        let raw = serde_json::json!({
            "store": "system",
            "caCertDirs": [dir.to_string_lossy()]
        });
        let obj = JsonObject::from_value(raw, "$.general.trust".to_owned()).unwrap();
        let mut warnings = Vec::new();
        let plan = parse_trust_with_warnings(obj, None, &mut warnings).unwrap();
        assert_eq!(plan.ca_cert_dirs().len(), 1);
        assert!(
            warnings.iter().any(|w| w.message.contains("subdirectory") && w.message.contains("nested.pem")),
            "expected subdirectory warning: {warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.message.contains("empty") && w.message.contains("empty.pem")),
            "expected empty file warning: {warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.message.contains("non-PEM") && w.message.contains("plain.crt")),
            "expected plain non-PEM warning: {warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.message.contains("malformed PEM") && w.message.contains("corrupt.pem")),
            "expected malformed PEM warning: {warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.message.contains("non-certificate filename") && w.message.contains("README.txt")),
            "expected unrecognized filename warning: {warnings:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
#[path = "../unit_tests/trust_inline_pem_envelope_tests.rs"]
mod trust_inline_pem_envelope_tests;
