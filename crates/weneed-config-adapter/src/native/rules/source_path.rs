// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Configured source names keep parent aliases. Cache and seed names also
//! normalize an existing parent so remote declarations can detect collisions.

use std::path::{Component, Path, PathBuf};

use super::{ConfigError, invalid};

pub(super) fn configured_name(
    text: &str,
    error_path: &str,
    directory: Option<&Path>,
) -> Result<PathBuf, ConfigError> {
    if text.is_empty() || text.contains('\0') {
        return Err(invalid(error_path, "expected a non-empty rule set path"));
    }
    let path = Path::new(text);
    let joined = if path.is_absolute() {
        path.to_owned()
    } else {
        directory
            .ok_or_else(|| {
                invalid(
                    error_path,
                    "relative rule set path requires a configuration directory",
                )
            })?
            .join(path)
    };
    if !crate::tls::supported_material_os_path(&joined) {
        return Err(invalid(error_path, "expected a local rule set file path"));
    }
    Ok(normalize_lexical_path(&joined))
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut stack = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(stack.last(), Some(Component::Normal(_))) {
                    stack.pop();
                } else if !matches!(stack.last(), Some(Component::RootDir)) {
                    stack.push(component);
                }
            }
            other => stack.push(other),
        }
    }
    stack.into_iter().collect()
}

pub(in crate::native) fn storage_name(
    text: &str,
    error_path: &str,
    directory: Option<&Path>,
) -> Result<PathBuf, ConfigError> {
    let normalized = configured_name(text, error_path, directory)?;
    if let (Some(parent), Some(name)) = (normalized.parent(), normalized.file_name())
        && let Ok(canon_parent) = std::fs::canonicalize(parent)
    {
        return Ok(canon_parent.join(name));
    }
    Ok(normalized)
}
