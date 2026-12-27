// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Android system archive locations, in lookup order. The SDK belongs to
//! the device, not the NDK build, host application's target, or tzdb release.

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

#[cfg(target_os = "android")]
pub(super) fn device_paths() -> Vec<PathBuf> {
    paths(
        weneed_network_source::android_timezone::device_api_level(),
        |key| std::env::var_os(key),
    )
}

fn root(value: Option<OsString>, default: &str) -> PathBuf {
    value
        .map(PathBuf::from)
        .filter(|path| path.is_absolute() && !path.components().any(|c| c == Component::ParentDir))
        .unwrap_or_else(|| Path::new(default).to_owned())
}

pub(super) fn paths(
    sdk: Option<u32>,
    mut get: impl FnMut(&str) -> Option<OsString>,
) -> Vec<PathBuf> {
    let mut paths = Vec::with_capacity(4);
    // Android 5.0 used a different overlay. 5.1 only searched /system.
    // Android 14 removed APK updates. Never guess an overlay for an unknown SDK.
    match sdk {
        Some(21) => paths.push(root(get("ANDROID_DATA"), "/data").join("misc/zoneinfo/tzdata")),
        Some(23..=33) => {
            paths.push(root(get("ANDROID_DATA"), "/data").join("misc/zoneinfo/current/tzdata"));
        }
        _ => {}
    }

    if sdk.is_none_or(|api| api >= 29) {
        let apex = root(get("ANDROID_TZDATA_ROOT"), "/apex/com.android.tzdata").join("etc/tz");
        // TzDataSetVersion selects an exact format on Android 15, 16 and 17.
        // A single APEX may serve several platforms. Never select its largest
        // directory. Bionic's unversioned file also works on newer releases.
        let version = match sdk {
            Some(35) => Some("8"),
            Some(36) => Some("9"),
            Some(37) => Some("10"),
            _ => None,
        };
        if let Some(version) = version {
            paths.push(apex.join("versioned").join(version).join("tzdata"));
        }
        paths.push(apex.join("tzdata"));
        if sdk == Some(29) {
            paths.push(
                root(get("ANDROID_RUNTIME_ROOT"), "/apex/com.android.runtime")
                    .join("etc/tz/tzdata"),
            );
        }
    }
    paths.push(root(get("ANDROID_ROOT"), "/system").join("usr/share/zoneinfo/tzdata"));
    paths
}
