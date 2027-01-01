// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Read managed values on one open key and preserve native string types.
//! Sibling names and localized command output never determine absence.

use std::io;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS,
};
use windows_sys::Win32::System::Registry::{
    HKEY_CURRENT_USER, KEY_QUERY_VALUE, REG_DWORD, REG_EXPAND_SZ, REG_SZ, RegCloseKey,
    RegOpenKeyExW, RegQueryValueExW, RegSetKeyValueW,
};

#[cfg(test)]
mod tests;

/// Only the three values managed by the system proxy adapter.
#[doc(hidden)]
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ProxySettings {
    pub enable: Option<u32>,
    pub server: Option<ProxyText>,
    pub bypass: Option<ProxyText>,
}

/// Stored type and raw text before any environment expansion.
#[doc(hidden)]
#[derive(Debug, PartialEq, Eq)]
pub struct ProxyText {
    pub raw: String,
    pub expandable: bool,
}

fn subkey(key: &str) -> io::Result<Vec<u16>> {
    let path = key
        .strip_prefix(r"HKCU\")
        .filter(|path| !path.trim_matches('\\').is_empty() && !path.contains('\0'))
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "expected a subkey under HKCU")
        })?;
    Ok(path.encode_utf16().chain([0]).collect())
}

fn found(status: u32) -> io::Result<bool> {
    match status {
        ERROR_SUCCESS => Ok(true),
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(false),
        error => Err(io::Error::from_raw_os_error(error.cast_signed())),
    }
}

/// Reads all managed values or a single named field for recovery. When
/// selecting a field, only that entry may be interpreted. An absent key
/// is distinct from an inaccessible key or a malformed selected value.
///
/// # Errors
/// Fails on an inaccessible key, unreadable or malformed value, or repeated size changes.
#[doc(hidden)]
pub fn read_proxy_settings(key: &str, field: Option<&str>) -> io::Result<Option<ProxySettings>> {
    if !matches!(
        field,
        None | Some("ProxyEnable" | "ProxyServer" | "ProxyOverride")
    ) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let path = subkey(key)?;
    let mut handle = null_mut();
    // SAFETY: path is a nonempty, terminated subkey under the predefined
    // per-user root. The output is writable for exactly one key handle.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            path.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &raw mut handle,
        )
    };
    if !found(status)? {
        return Ok(None);
    }
    let settings = observe(field, |name| {
        let wide: Vec<_> = name.encode_utf16().chain([0]).collect();
        read_value(|data, kind, size| {
            // SAFETY: the successful open keeps the key live for the whole
            // call. The name is terminated and size is the writable byte
            // length of data. The reserved argument is null.
            unsafe {
                RegQueryValueExW(handle, wide.as_ptr(), null(), kind, data.as_mut_ptr(), size)
            }
        })
    });
    // SAFETY: only a successful open of a nonempty path reaches this point.
    // Close once after the last query, including every ordinary error path.
    let closed = unsafe { RegCloseKey(handle) };
    if closed != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(closed.cast_signed()));
    }
    settings.map(Some)
}

const MAX_VALUE_BYTES: usize = 1024 * 1024;

struct RawValue {
    kind: u32,
    data: Vec<u8>,
}

fn malformed() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid proxy registry value")
}

fn read_value(
    mut query: impl FnMut(&mut [u8], &mut u32, &mut u32) -> u32,
) -> io::Result<Option<RawValue>> {
    let mut data = vec![0; 512];
    for _ in 0..4 {
        let mut kind = 0;
        let mut size = u32::try_from(data.len()).map_err(|_| malformed())?;
        let status = query(&mut data, &mut kind, &mut size);
        let bytes = usize::try_from(size).map_err(|_| malformed())?;
        if status == ERROR_MORE_DATA {
            // Reject inconsistent and oversized lengths before allocating.
            if bytes <= data.len() || bytes > MAX_VALUE_BYTES {
                return Err(malformed());
            }
            data.resize(bytes, 0);
        } else if !found(status)? {
            return Ok(None);
        } else if bytes > data.len() {
            return Err(malformed());
        } else {
            data.truncate(bytes);
            return Ok(Some(RawValue { kind, data }));
        }
    }
    Err(io::Error::other(
        "proxy registry value changed while reading",
    ))
}

fn encode_text(raw: &str, expandable: bool) -> io::Result<RawValue> {
    if raw.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "embedded registry NUL",
        ));
    }
    if raw.encode_utf16().take(MAX_VALUE_BYTES / 2).count() >= MAX_VALUE_BYTES / 2 {
        return Err(malformed());
    }
    let data: Vec<u8> = raw
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect();
    Ok(RawValue {
        kind: if expandable { REG_EXPAND_SZ } else { REG_SZ },
        data,
    })
}

/// Writes one managed string as literal UTF-16, without command-line parsing,
/// environment expansion or a process command-line length limit.
///
/// # Errors
/// Returns an error for an invalid key, field or value, or a failed write.
#[doc(hidden)]
pub fn write_proxy_text(key: &str, name: &str, raw: &str, expandable: bool) -> io::Result<()> {
    if !matches!(name, "ProxyServer" | "ProxyOverride") {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let path = subkey(key)?;
    let wide: Vec<_> = name.encode_utf16().chain([0]).collect();
    let value = encode_text(raw, expandable)?;
    let bytes = u32::try_from(value.data.len()).map_err(|_| malformed())?;
    // SAFETY: both names are terminated; the type is REG_SZ or REG_EXPAND_SZ.
    // The buffer remains live and includes the terminating UTF-16 zero in
    // its checked byte length. The predefined HKCU handle is borrowed.
    let result = unsafe {
        RegSetKeyValueW(
            HKEY_CURRENT_USER,
            path.as_ptr(),
            wide.as_ptr(),
            value.kind,
            value.data.as_ptr().cast(),
            bytes,
        )
    };
    if result != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(result.cast_signed()));
    }
    Ok(())
}

fn dword(value: RawValue) -> io::Result<u32> {
    if value.kind != REG_DWORD {
        return Err(malformed());
    }
    Ok(u32::from_le_bytes(
        value.data.try_into().map_err(|_| malformed())?,
    ))
}

fn text(value: &RawValue) -> io::Result<ProxyText> {
    let (pairs, remainder) = value.data.as_chunks::<2>();
    if !matches!(value.kind, REG_SZ | REG_EXPAND_SZ) || !remainder.is_empty() {
        return Err(malformed());
    }
    // A stored string need not have a final terminator. Keep the original,
    // unexpanded contents. A replay needs room for one terminating zero.
    let units: Vec<_> = pairs.iter().copied().map(u16::from_le_bytes).collect();
    let units = units.strip_suffix(&[0]).unwrap_or(&units);
    if units.contains(&0) || units.len() >= MAX_VALUE_BYTES / 2 {
        return Err(malformed());
    }
    Ok(ProxyText {
        raw: String::from_utf16(units).map_err(|_| malformed())?,
        expandable: value.kind == REG_EXPAND_SZ,
    })
}

fn observe(
    field: Option<&str>,
    mut read: impl FnMut(&str) -> io::Result<Option<RawValue>>,
) -> io::Result<ProxySettings> {
    let mut query = |name: &str| {
        if field.is_none_or(|selected| selected == name) {
            read(name)
        } else {
            Ok(None)
        }
    };
    Ok(ProxySettings {
        enable: query("ProxyEnable")?.map(dword).transpose()?,
        server: query("ProxyServer")?.as_ref().map(text).transpose()?,
        bypass: query("ProxyOverride")?.as_ref().map(text).transpose()?,
    })
}
