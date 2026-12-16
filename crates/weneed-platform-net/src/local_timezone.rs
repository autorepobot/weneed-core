// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Platform detection runs on the preparing thread and refresh owner.
//! A host push validates the supplied ID before publishing it to live slots.
//! Explicit names are resolved afresh on every probe, including a new TZDIR.
use std::path::{Component, Path};
use weneed_routing_core::{CompiledTimeZone, TimeZoneDatabase, read_local_time_zone};

mod host;
#[cfg(any(test, feature = "test-support"))]
pub use host::HostTimeZones;
pub use host::{TimeZoneSubscription, TimeZoneUpdate, set_host_time_zone};
#[cfg(any(test, not(any(windows, target_os = "android"))))]
mod openwrt;
#[cfg(any(test, not(any(windows, target_os = "android"))))]
mod unix;
#[cfg(windows)]
mod windows;

/// Snapshot the current host timezone with no process-global result cache.
///
/// # Errors
/// Fails instead of substituting UTC when a probe or parse fails.
pub fn probe_local_time_zone(unix_ms: i64) -> Result<CompiledTimeZone, String> {
    let database = TimeZoneDatabase::default();
    let supplied = host::current();
    let zone = if let Some(id) = supplied {
        database.host_zone(&id)?
    } else {
        match std::env::var("TZ") {
            #[cfg(target_os = "linux")]
            Ok(setting) if setting.is_empty() => unix::probe(&database, true)?,
            Ok(setting) => from_setting(&database, &setting)?,
            Err(std::env::VarError::NotPresent) => platform_zone(&database, unix_ms)?,
            Err(std::env::VarError::NotUnicode(_)) => return Err("non-UTF8 TZ setting".into()),
        }
    };
    if zone.offset_secs_at_ms(unix_ms).is_none() {
        return Err("local timezone does not cover the current instant".into());
    }
    Ok(zone)
}

fn from_setting(database: &TimeZoneDatabase, setting: &str) -> Result<CompiledTimeZone, String> {
    if setting.is_empty() {
        return CompiledTimeZone::from_posix("UTC0");
    }
    let name = setting.strip_prefix(':').unwrap_or(setting);
    let path = Path::new(name);
    if path.is_absolute() || name.starts_with("./") || name.starts_with("../") {
        return from_file(path, None)?.ok_or_else(|| "TZ file unavailable".into());
    }
    named_or_posix(database, name)
}

fn named_or_posix(database: &TimeZoneDatabase, name: &str) -> Result<CompiledTimeZone, String> {
    match database.host_zone(name) {
        Ok(zone) => Ok(zone),
        Err(reason) => CompiledTimeZone::from_posix(name).map_err(|_| reason),
    }
}

fn from_file(path: &Path, hint: Option<&str>) -> Result<Option<CompiledTimeZone>, String> {
    #[cfg(unix)]
    let (path, linked_name) = follow_localtime_links(path, |path| std::fs::read_link(path));
    #[cfg(not(unix))]
    let linked_name = zoneinfo_name(path);
    let resolved = match path.canonicalize() {
        Ok(path) => path,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    let zone_id = zoneinfo_name(&resolved).or(linked_name);
    read_local_time_zone(&resolved, zone_id.as_deref().or(hint))
}

// The final file can be a content-addressed object outside zoneinfo. Follow
// relative links from their own parent, keeping the name only as a supplement.
// Canonicalization of the last observed path still checks loops and missing files.
#[cfg(any(unix, test))]
fn follow_localtime_links(
    path: &Path,
    mut read_link: impl FnMut(&Path) -> std::io::Result<std::path::PathBuf>,
) -> (std::path::PathBuf, Option<String>) {
    const MAX_HINT_HOPS: usize = 10;
    let mut current = path.to_owned();
    let mut name = zoneinfo_name(path);
    for _ in 0..MAX_HINT_HOPS {
        let Ok(target) = read_link(&current) else {
            break;
        };
        current.pop();
        current.push(target);
        if let Some(id) = zoneinfo_name(&current) {
            name = Some(id);
        }
    }
    (current, name)
}

fn zoneinfo_name(path: &Path) -> Option<String> {
    let mut suffix = Vec::new();
    for part in path.components().rev() {
        let Component::Normal(part) = part else {
            return None;
        };
        let name = part.to_str()?;
        if name == "zoneinfo" || (cfg!(windows) && name.eq_ignore_ascii_case("zoneinfo")) {
            suffix.reverse();
            return (!suffix.is_empty()).then(|| suffix.join("/"));
        }
        suffix.push(name);
    }
    None
}

#[cfg(windows)]
fn platform_zone(_: &TimeZoneDatabase, unix_ms: i64) -> Result<CompiledTimeZone, String> {
    windows::probe(unix_ms)
}

#[cfg(target_os = "android")]
fn platform_zone(database: &TimeZoneDatabase, _: i64) -> Result<CompiledTimeZone, String> {
    let id = weneed_network_source::android_timezone::time_zone_id().map_err(|e| e.to_string())?;
    database.host_zone(&id)
}

#[cfg(not(any(windows, target_os = "android")))]
fn platform_zone(database: &TimeZoneDatabase, _: i64) -> Result<CompiledTimeZone, String> {
    unix::probe(database, false)
}

#[cfg(test)]
mod sources_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zoneinfo_directory_yields_only_a_normalized_suffix() {
        assert_eq!(
            zoneinfo_name(Path::new("/usr/share/zoneinfo/right/America/New_York")).as_deref(),
            Some("right/America/New_York")
        );
        for path in [
            "/zoneinfo",
            "/other-zoneinfo/Asia/Tokyo",
            "/zoneinfo/../Asia/Tokyo",
        ] {
            assert_eq!(zoneinfo_name(Path::new(path)), None, "{path}");
        }
        #[cfg(windows)]
        for path in [
            r"C:\zoneinfo\Asia\Tokyo",
            r"\\?\D:\tz\ZoneInfo\Asia\Tokyo",
            r"\\server\share\zoneinfo\Asia/Tokyo",
        ] {
            assert_eq!(
                zoneinfo_name(Path::new(path)).as_deref(),
                Some("Asia/Tokyo"),
                "{path}"
            );
        }
    }

    #[test]
    fn host_settings_accept_installation_prefixes_and_posix_expressions() {
        let db = TimeZoneDatabase::default();
        for setting in [
            ":right/America/New_York",
            "posix/America/New_York",
            "EST5EDT,M3.2.0,M11.1.0",
        ] {
            let zone = from_setting(&db, setting).expect("host setting");
            assert_eq!(zone.offset_secs_at(1_710_054_000), Some(-14_400));
        }
        assert!(from_setting(&db, "Mars/Olympus").is_err());
        assert_eq!(
            from_setting(&db, "")
                .expect("explicit UTC")
                .offset_secs_at(0),
            Some(0)
        );
    }
}
