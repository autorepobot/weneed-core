// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

const MANIFEST_NAMES: &[&str] = &[
    "manifest.json",
    "asset-manifest.json",
    "assets-manifest.json",
    "certs/manifest.json",
];
const CA_CANDIDATES: &[&str] = &[
    "certs/ca.crt",
    "certs/root.pem",
    "certs/ca.pem",
    "certs/root.crt",
];
const LEAF_CANDIDATES: &[&str] = &[
    "certs/leaf.crt",
    "certs/leaf.pem",
    "certs/anytls.test.crt",
    "certs/server.crt",
];
const KEY_CANDIDATES: &[&str] = &[
    "certs/leaf.key",
    "certs/leaf-key.pem",
    "certs/anytls.test.key",
    "certs/server.key",
];

pub(crate) struct Assets {
    pub(crate) root: PathBuf,
    pub(crate) anytls_go: PathBuf,
    pub(crate) sing_box: PathBuf,
    pub(crate) mihomo: PathBuf,
    pub(crate) ca: PathBuf,
    pub(crate) leaf: PathBuf,
    pub(crate) key: PathBuf,
}

impl Assets {
    pub(crate) fn discover(root: &Path) -> Result<Self, String> {
        if !root.is_dir() {
            return Err(format!(
                "external AnyTLS asset directory is missing: {}; expected bin/anytls-server-ca.exe, bin/sing-box.exe, bin/mihomo.exe and CA/leaf certificates",
                root.display()
            ));
        }
        let manifest = load_manifest(root)?;
        let manifest_directory = manifest
            .as_ref()
            .and_then(|(_, path)| path.parent())
            .unwrap_or(root);
        let manifest_value = manifest.as_ref().map(|(value, _)| value);
        let ca = certificate_path(
            root,
            manifest_directory,
            manifest_value,
            &[
                "ca_cert",
                "ca_certificate",
                "ca",
                "root_pem",
                "root_certificate",
                "rootCertificates",
            ],
            CA_CANDIDATES,
            "CA certificate",
        )?;
        let leaf = certificate_path(
            root,
            manifest_directory,
            manifest_value,
            &[
                "leaf_cert",
                "leaf_certificate",
                "leaf_crt",
                "certificate_path",
                "cert_path",
                "server_certificate",
                "server_cert",
                "certificate",
                "leaf",
            ],
            LEAF_CANDIDATES,
            "leaf certificate",
        )?;
        let key = certificate_path(
            root,
            manifest_directory,
            manifest_value,
            &[
                "leaf_key",
                "private_key_path",
                "key_path",
                "server_key",
                "private_key",
                "key",
            ],
            KEY_CANDIDATES,
            "leaf private key",
        )?;
        Ok(Self {
            root: root.to_path_buf(),
            anytls_go: required_file(&root.join("bin/anytls-server-ca.exe"))?,
            sing_box: required_file(&root.join("bin/sing-box.exe"))?,
            mihomo: required_file(&root.join("bin/mihomo.exe"))?,
            ca,
            leaf,
            key,
        })
    }
}

fn load_manifest(root: &Path) -> Result<Option<(Value, PathBuf)>, String> {
    for name in MANIFEST_NAMES {
        let path = root.join(name);
        if !path.exists() {
            continue;
        }
        let text = fs::read_to_string(&path)
            .map_err(|error| format!("cannot read asset manifest {}: {error}", path.display()))?;
        let value = serde_json::from_str(&text)
            .map_err(|error| format!("invalid asset manifest {}: {error}", path.display()))?;
        return Ok(Some((value, path)));
    }
    Ok(None)
}

fn certificate_path(
    root: &Path,
    manifest_directory: &Path,
    manifest: Option<&Value>,
    keys: &[&str],
    fallbacks: &[&str],
    description: &str,
) -> Result<PathBuf, String> {
    if let Some(configured) = manifest.and_then(|value| find_path(value, keys)) {
        let configured = PathBuf::from(configured);
        let candidates = if configured.is_absolute() {
            vec![configured]
        } else {
            vec![root.join(&configured), manifest_directory.join(&configured)]
        };
        for candidate in candidates {
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
        return Err(format!(
            "asset manifest {description} does not name an existing file (relative paths were resolved from {} and {})",
            root.display(),
            manifest_directory.display()
        ));
    }
    for candidate in fallbacks {
        let path = root.join(candidate);
        if path.is_file() {
            return Ok(path);
        }
    }
    Err(format!(
        "external AnyTLS {description} is missing below {}; looked for {fallbacks:?} and optional manifest keys {keys:?}",
        root.display()
    ))
}

fn find_path(value: &Value, keys: &[&str]) -> Option<String> {
    match value {
        Value::Object(object) => {
            for key in keys {
                if let Some(found) = object.get(*key).and_then(path_string) {
                    return Some(found);
                }
            }
            object.values().find_map(|child| find_path(child, keys))
        }
        Value::Array(values) => values.iter().find_map(|child| find_path(child, keys)),
        _ => None,
    }
}

fn path_string(value: &Value) -> Option<String> {
    match value {
        Value::String(path) => Some(path.clone()),
        Value::Array(paths) => paths.first().and_then(path_string),
        Value::Object(object) => object.get("path").and_then(path_string),
        _ => None,
    }
}

fn required_file(path: &Path) -> Result<PathBuf, String> {
    if path.is_file() {
        Ok(path.to_path_buf())
    } else {
        Err(format!(
            "required external AnyTLS peer executable is missing: {}",
            path.display()
        ))
    }
}
