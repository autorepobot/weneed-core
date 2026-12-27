// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One named-zone cache per configuration compile or local refresh.
//! Matching never performs a filesystem lookup or consults this cache.
use super::{CompiledTimeZone, bundle};
use std::collections::HashMap;
use std::fs::{File, Metadata};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[cfg(any(target_os = "android", test))]
mod android;

const MAX_ZONE_BYTES: u64 = 2 * 1024 * 1024;
const ROOTS: &[&str] = &[
    "/usr/share/zoneinfo",
    "/usr/share/lib/zoneinfo",
    "/etc/zoneinfo",
];

/// Interned immutable zones. Drop this cache once the new rules have been built.
#[derive(Debug)]
pub struct TimeZoneDatabase {
    directory: Option<PathBuf>,
    zones: HashMap<Box<str>, Arc<CompiledTimeZone>>,
    #[cfg(any(target_os = "android", test))]
    android: Option<android::Catalog>,
}

impl Default for TimeZoneDatabase {
    fn default() -> Self {
        Self::new(
            std::env::var_os("TZDIR")
                .filter(|dir| !dir.is_empty())
                .map(PathBuf::from),
        )
    }
}

impl TimeZoneDatabase {
    #[must_use]
    pub fn new(directory: Option<PathBuf>) -> Self {
        Self {
            directory,
            zones: HashMap::new(),
            #[cfg(any(target_os = "android", test))]
            android: cfg!(target_os = "android").then(android::Catalog::default),
        }
    }

    /// Compile a configured zone, keeping aliases but excluding installation subdirectories.
    ///
    /// # Errors
    /// Returns an error on invalid names, broken files or unknown zones.
    pub fn named(&mut self, name: &str) -> Result<Arc<CompiledTimeZone>, String> {
        if !is_safe_iana_zone_name(name)
            || name.split_once('/').is_some_and(|(dir, _)| {
                dir.eq_ignore_ascii_case("right") || dir.eq_ignore_ascii_case("posix")
            })
        {
            return Err(format!("invalid timezone identifier {name:?}"));
        }
        if let Some(hit) = self.zones.get(name) {
            return Ok(Arc::clone(hit));
        }
        let zone = self.compile(name)?;
        self.zones.insert(name.into(), Arc::clone(&zone));
        Ok(zone)
    }

    fn compile(&mut self, name: &str) -> Result<Arc<CompiledTimeZone>, String> {
        if let Some(zone) = self.zone_file(name, name)? {
            return Ok(Arc::new(zone));
        }
        #[cfg(any(target_os = "android", test))]
        if let Some(android) = &mut self.android {
            return android
                .named(name)
                .or_else(|error| fallback(name, error).map(Arc::new));
        }
        embedded(name).map(Arc::new)
    }

    /// Resolve a host setting. System TZ installations may use right/ or posix/.
    ///
    /// # Errors
    /// Returns an error when the setting cannot be resolved.
    pub fn host_zone(&self, name: &str) -> Result<CompiledTimeZone, String> {
        let canonical = host_zone_name(name);
        if !is_safe_iana_zone_name(name) || !is_safe_iana_zone_name(canonical) {
            return Err("invalid host timezone identifier".into());
        }
        if let Some(zone) = self.zone_file(name, canonical)? {
            return Ok(zone);
        }
        #[cfg(any(target_os = "android", test))]
        if let Some(android) = &self.android {
            return android
                .host(canonical)
                .or_else(|error| fallback(canonical, error));
        }
        embedded(canonical)
    }

    fn zone_file(&self, name: &str, canonical: &str) -> Result<Option<CompiledTimeZone>, String> {
        // A broken explicit override must not silently change the configured timezone.
        if let Some(root) = &self.directory
            && let Some(zone) = read_local_time_zone(&root.join(name), Some(canonical))?
        {
            return Ok(Some(zone));
        }
        #[cfg(any(target_os = "android", test))]
        let roots = self
            .android
            .as_ref()
            .map_or(ROOTS, android::Catalog::loose_roots);
        #[cfg(not(any(target_os = "android", test)))]
        let roots = ROOTS;
        for root in roots {
            match read_local_time_zone(&Path::new(root).join(name), Some(canonical)) {
                Ok(None) => {}
                #[cfg(any(target_os = "android", test))]
                Err(_) if self.android.is_some() => {}
                result => return result,
            }
        }
        Ok(None)
    }
}

fn embedded(name: &str) -> Result<CompiledTimeZone, String> {
    let data = bundle::lookup(name).ok_or_else(|| format!("unknown IANA timezone {name:?}"))?;
    CompiledTimeZone::from_tzif(data, None)
}

#[cfg(any(target_os = "android", test))]
fn fallback(name: &str, error: String) -> Result<CompiledTimeZone, String> {
    CompiledTimeZone::from_tzif(bundle::lookup(name).ok_or(error)?, None)
}

fn host_zone_name(name: &str) -> &str {
    name.strip_prefix("right/")
        .or_else(|| name.strip_prefix("posix/"))
        .unwrap_or(name)
}

/// Load a named or anonymous localtime file with an explicit size limit.
///
/// # Errors
/// Returns an error for malformed, unreadable or oversized files.
pub fn read_local_time_zone(
    path: &Path,
    name: Option<&str>,
) -> Result<Option<CompiledTimeZone>, String> {
    read_zone_file(path)?
        .map(|bytes| CompiledTimeZone::from_tzif(&bytes, name.map(host_zone_name)))
        .transpose()
}

fn absent(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
}

fn open_bounded(path: &Path, max: u64) -> io::Result<(File, Metadata)> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A FIFO must not stall preparation or prevent the worker from joining.
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a bounded regular timezone file",
        ));
    }
    Ok((file, meta))
}

fn read_zone_file(path: &Path) -> Result<Option<Vec<u8>>, String> {
    let file = match open_bounded(path, MAX_ZONE_BYTES) {
        Ok((file, _)) => file,
        Err(e) if absent(&e) => return Ok(None),
        Err(e) => return Err(format!("cannot open timezone data: {}", e.kind())),
    };
    let mut data = Vec::new();
    file.take(MAX_ZONE_BYTES + 1)
        .read_to_end(&mut data)
        .map_err(|e| e.to_string())?;
    if data.len() as u64 > MAX_ZONE_BYTES {
        return Err("timezone file exceeds size limit".into());
    }
    Ok(Some(data))
}

fn is_safe_iana_zone_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 128 {
        return false;
    }
    for segment in name.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return false;
        }
        if !segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+'))
        {
            return false;
        }
    }
    true
}
