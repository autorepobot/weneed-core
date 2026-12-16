// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! File and platform source ordering for Unix hosts.
use std::io::{self, Read};
use std::path::Path;

use super::{CompiledTimeZone, TimeZoneDatabase, from_file, named_or_posix, openwrt};

const TEXT_LIMIT: u64 = 256;
const UCI_LIMIT: u64 = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum System {
    Linux,
    FreeBsd,
    Ios,
    Other,
}

#[cfg(not(any(windows, target_os = "android")))]
pub(super) fn probe(
    database: &TimeZoneDatabase,
    empty_tz: bool,
) -> Result<CompiledTimeZone, String> {
    let system = if cfg!(target_os = "linux") {
        System::Linux
    } else if cfg!(target_os = "freebsd") {
        System::FreeBsd
    } else if cfg!(target_os = "ios") {
        System::Ios
    } else {
        System::Other
    };
    probe_at(database, Path::new("/"), system, empty_tz, || {
        #[cfg(target_os = "ios")]
        {
            weneed_network_source::ios_timezone::time_zone_id().map_err(|e| e.to_string())
        }
        #[cfg(not(target_os = "ios"))]
        {
            Err("native iOS timezone unavailable".into())
        }
    })
}

pub(super) fn probe_at(
    database: &TimeZoneDatabase,
    root: &Path,
    system: System,
    empty_tz: bool,
    ios_id: impl FnOnce() -> Result<String, String>,
) -> Result<CompiledTimeZone, String> {
    let etc = root.join("etc");
    // The musl patch is a distribution policy, not a property of musl itself.
    let openwrt = system == System::Linux
        && (etc.join("openwrt_release").is_file() || etc.join("openwrt_version").is_file());
    if empty_tz && !openwrt {
        return CompiledTimeZone::from_posix("UTC0");
    }
    if openwrt && let Some(value) = text_file(&etc.join("TZ"), TEXT_LIMIT)? {
        return named_or_posix(database, &value);
    }

    let saved = if system == System::FreeBsd {
        text_file(&root.join("var/db/zoneinfo"), TEXT_LIMIT)
    } else {
        Ok(None)
    };
    let hints = [saved, text_file(&etc.join("timezone"), TEXT_LIMIT)];
    // A stable file (or its own symlink target) takes precedence over a possibly
    // stale name. An inaccessible hint must not hide a valid localtime file.
    let hint = hints.iter().find_map(|item| item.as_ref().ok()?.as_deref());
    let mut error = "no local timezone source".to_owned();
    match from_file(&etc.join("localtime"), hint) {
        Ok(Some(zone)) => return Ok(zone),
        Err(reason) if system != System::Ios => return Err(reason),
        Err(reason) => error = reason,
        Ok(None) => {}
    }
    for candidate in hints {
        let result = match candidate {
            Ok(None) => continue,
            Ok(Some(name)) => database.host_zone(&name),
            Err(reason) => Err(reason),
        };
        match result {
            Ok(zone) => return Ok(zone),
            Err(reason) => error = reason,
        }
    }
    if system == System::Ios {
        // A sandbox may deny access even to the canonical path. The native
        // fallback is only for OS discovery, never explicit host/TZ overrides.
        return ios_id()
            .and_then(|id| database.host_zone(&id))
            .map_err(|native| format!("{error} (iOS timezone lookup also failed with {native})"));
    }
    if openwrt && let Some(config) = text_file(&etc.join("config/system"), UCI_LIMIT)? {
        return openwrt::from_uci(database, &config);
    }
    // On ordinary Linux preserve localtime and timezone precedence. A
    // standalone /etc/TZ can still provide a last resort on small images.
    if system == System::Linux
        && !openwrt
        && let Some(value) = text_file(&etc.join("TZ"), TEXT_LIMIT)?
    {
        return named_or_posix(database, &value);
    }
    Err(error)
}

fn text_file(path: &Path, limit: u64) -> Result<Option<String>, String> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read timezone source: {}", e.kind())),
    };
    let metadata = file.metadata().map_err(|e| e.to_string())?;
    if !metadata.is_file() || metadata.len() > limit {
        return Err("invalid timezone source type or size".into());
    }
    let mut text = String::new();
    let count = file
        .take(limit + 1)
        .read_to_string(&mut text)
        .map_err(|e| e.to_string())?;
    if count as u64 > limit || text.contains('\0') || text.trim().is_empty() {
        return Err("empty, oversized or invalid timezone source".into());
    }
    Ok(Some(text.trim().to_owned()))
}
