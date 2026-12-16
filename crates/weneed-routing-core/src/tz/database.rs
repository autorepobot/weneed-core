// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One named-zone cache per configuration compile or local refresh.
//! Matching never performs a filesystem lookup or consults this cache.
use super::{CompiledTimeZone, bundle};
use std::collections::HashMap;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const MAX_ZONE_BYTES: u64 = 2 * 1024 * 1024;
#[cfg(target_os = "android")]
type AndroidArchive = std::sync::OnceLock<Result<Option<Vec<u8>>, String>>;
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
    #[cfg(target_os = "android")]
    archives: [AndroidArchive; 2],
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
            #[cfg(target_os = "android")]
            archives: std::array::from_fn(|_| AndroidArchive::new()),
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
        let zone = Arc::new(self.host_zone(name)?);
        self.zones.insert(name.into(), Arc::clone(&zone));
        Ok(zone)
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
        for root in self
            .directory
            .iter()
            .map(PathBuf::as_path)
            .chain(ROOTS.iter().map(Path::new))
        {
            if let Some(data) = read_zone_file(&root.join(name))? {
                return CompiledTimeZone::from_tzif(&data, Some(canonical));
            }
        }
        #[cfg(target_os = "android")]
        if let Some(zone) = android_zone(&self.archives, canonical)? {
            return Ok(zone);
        }
        let data =
            bundle::lookup(canonical).ok_or_else(|| format!("unknown IANA timezone {name:?}"))?;
        CompiledTimeZone::from_tzif(data, None)
    }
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

fn read_zone_file(path: &Path) -> Result<Option<Vec<u8>>, String> {
    bounded_read(path, MAX_ZONE_BYTES)
}

fn bounded_read(path: &Path, max: u64) -> Result<Option<Vec<u8>>, String> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A FIFO must not stall preparation or prevent the worker from joining.
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(format!("cannot open timezone data: {}", e.kind())),
    };
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.len() > max {
        return Err("expected a bounded regular timezone file".into());
    }
    let mut data = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut data)
        .map_err(|e| e.to_string())?;
    if data.len() as u64 > max {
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

#[cfg(target_os = "android")]
fn android_zone(
    archives: &[AndroidArchive; 2],
    name: &str,
) -> Result<Option<CompiledTimeZone>, String> {
    let paths = [
        "/apex/com.android.tzdata/etc/tz/tzdata",
        "/system/usr/share/zoneinfo/tzdata",
    ];
    for (archive, path) in archives.iter().zip(paths) {
        let cached = archive.get_or_init(|| bounded_read(Path::new(path), 16 * 1024 * 1024));
        if let Some(blob) = cached.as_ref().map_err(Clone::clone)?
            && let Some(bytes) = lookup_android_tzdata(blob, name)
        {
            return CompiledTimeZone::from_tzif(bytes, Some(name)).map(Some);
        }
    }
    Ok(None)
}

#[cfg(any(target_os = "android", test))]
fn lookup_android_tzdata<'a>(blob: &'a [u8], name: &str) -> Option<&'a [u8]> {
    const ENTRY_LEN: usize = 52;
    let hdr = blob.first_chunk::<24>()?;
    if !hdr.starts_with(b"tzdata") {
        return None;
    }
    let index_offset =
        usize::try_from(u32::from_be_bytes([hdr[12], hdr[13], hdr[14], hdr[15]])).ok()?;
    let data_offset =
        usize::try_from(u32::from_be_bytes([hdr[16], hdr[17], hdr[18], hdr[19]])).ok()?;
    let zone_tab_offset =
        usize::try_from(u32::from_be_bytes([hdr[20], hdr[21], hdr[22], hdr[23]])).ok()?;
    if index_offset < 24 || data_offset > zone_tab_offset || zone_tab_offset > blob.len() {
        return None;
    }

    let index_slice = blob.get(index_offset..data_offset)?;
    if !index_slice.len().is_multiple_of(ENTRY_LEN) {
        return None;
    }
    let (chunks, _) = index_slice.as_chunks::<ENTRY_LEN>();
    for chunk in chunks {
        let name_end = chunk[..40].iter().position(|&b| b == 0).unwrap_or(40);
        let Ok(entry_name) = std::str::from_utf8(chunk.get(..name_end)?) else {
            continue;
        };
        if entry_name == name {
            let rel_start = usize::try_from(u32::from_be_bytes([
                chunk[40], chunk[41], chunk[42], chunk[43],
            ]))
            .ok()?;
            let length = usize::try_from(u32::from_be_bytes([
                chunk[44], chunk[45], chunk[46], chunk[47],
            ]))
            .ok()?;
            let start = data_offset.checked_add(rel_start)?;
            let end = start.checked_add(length)?;
            return blob.get(..zone_tab_offset)?.get(start..end);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn android_index_keeps_payload_inside_the_data_section() {
        let mut data = b"tzdata2026f\0".to_vec();
        for position in [24_u32, 76, 80] {
            data.extend_from_slice(&position.to_be_bytes());
        }
        data.extend_from_slice(b"Etc/UTC");
        data.resize(68, 0);
        data.extend_from_slice(&4_u32.to_be_bytes());
        data.resize(76, 0);
        data.extend_from_slice(b"TZifzone.tab");
        assert_eq!(
            lookup_android_tzdata(&data, "Etc/UTC"),
            Some(b"TZif".as_slice())
        );
        assert_eq!(lookup_android_tzdata(&data, "Etc/GMT"), None);
        data[71] = 5;
        assert_eq!(lookup_android_tzdata(&data, "Etc/UTC"), None);
    }
}
