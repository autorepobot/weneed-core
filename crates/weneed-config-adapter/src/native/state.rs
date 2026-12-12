// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::path::{Path, PathBuf};

use crate::json::JsonObject;
use crate::{ConfigError, ConfigWarning};

use super::{invalid, missing, optional_bool, optional_string};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct StateBuckets(u8);

impl StateBuckets {
    const DNS_CACHE: u8 = 1 << 0;
    const SELECTED: u8 = 1 << 1;
    const MODE: u8 = 1 << 2;
    const FAKE_IP: u8 = 1 << 3;

    const fn has(self, bit: u8) -> bool {
        (self.0 & bit) != 0
    }

    const fn clear(&mut self, bit: u8) {
        self.0 &= !bit;
    }
}

/// An enabled native state namespace compiled without opening it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeStatePlan {
    directory: PathBuf,
    profile_id: Box<str>,
    buckets: StateBuckets,
}

impl NativeStatePlan {
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    #[must_use]
    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }

    #[must_use]
    pub const fn store_dns_cache(&self) -> bool {
        self.buckets.has(StateBuckets::DNS_CACHE)
    }

    #[must_use]
    pub const fn store_selected(&self) -> bool {
        self.buckets.has(StateBuckets::SELECTED)
    }

    #[must_use]
    pub const fn store_mode(&self) -> bool {
        self.buckets.has(StateBuckets::MODE)
    }

    #[must_use]
    pub const fn store_fake_ip(&self) -> bool {
        self.buckets.has(StateBuckets::FAKE_IP)
    }

    pub(super) fn disable_dns_cache(&mut self) {
        self.buckets.clear(StateBuckets::DNS_CACHE);
    }
}

pub(super) fn parse(
    mut object: JsonObject,
    directory: Option<&Path>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<Option<NativeStatePlan>, ConfigError> {
    let enabled = optional_bool(&mut object, "enabled")?.unwrap_or(false);
    let path = optional_string(&mut object, "dir")?;
    let profile = optional_string(&mut object, "profileId")?;
    let store_dns_cache = optional_bool(&mut object, "storeDnsCache")?;
    let store_selected = optional_bool(&mut object, "storeSelected")?;
    let store_mode = optional_bool(&mut object, "storeMode")?;
    let store_fake_ip = optional_bool(&mut object, "storeFakeIp")?;
    let dir_field = object.field_path("dir");
    let profile_field = object.field_path("profileId");
    if path
        .as_ref()
        .is_some_and(|path| path.trim().is_empty() || path.contains('\0'))
    {
        return Err(invalid(
            dir_field,
            "state directory must be a non-empty local path",
        ));
    }
    if profile.as_ref().is_some_and(|profile| {
        profile.contains(['/', '\\'])
            || profile.contains("..")
            || profile.chars().any(char::is_control)
    }) {
        return Err(invalid(profile_field, "invalid state profile identifier"));
    }
    if !enabled {
        for field in [
            path.map(|_| dir_field),
            profile.map(|_| profile_field),
            store_dns_cache.map(|_| object.field_path("storeDnsCache")),
            store_selected.map(|_| object.field_path("storeSelected")),
            store_mode.map(|_| object.field_path("storeMode")),
            store_fake_ip.map(|_| object.field_path("storeFakeIp")),
        ]
        .into_iter()
        .flatten()
        {
            warnings.push(ConfigWarning {
                path: field,
                message: "state setting is ignored while persistence is disabled".into(),
            });
        }
        object.finish()?;
        return Ok(None);
    }
    let path = path.ok_or_else(|| missing(&object, "dir"))?;
    let path = Path::new(&path);
    let path = if path.is_absolute() {
        path.to_owned()
    } else {
        directory
            .ok_or_else(|| {
                invalid(
                    &dir_field,
                    "relative state directory requires a configuration directory",
                )
            })?
            .join(path)
    };
    if std::fs::metadata(&path).is_ok_and(|metadata| !metadata.is_dir()) {
        return Err(invalid(&dir_field, "state dir must be a directory"));
    }
    object.finish()?;
    let mut buckets = 0u8;
    if store_dns_cache.unwrap_or(false) {
        buckets |= StateBuckets::DNS_CACHE;
    }
    if store_selected.unwrap_or(true) {
        buckets |= StateBuckets::SELECTED;
    }
    if store_mode.unwrap_or(true) {
        buckets |= StateBuckets::MODE;
    }
    if store_fake_ip.unwrap_or(true) {
        buckets |= StateBuckets::FAKE_IP;
    }
    Ok(Some(NativeStatePlan {
        directory: path,
        profile_id: profile.unwrap_or_default().into_boxed_str(),
        buckets: StateBuckets(buckets),
    }))
}
