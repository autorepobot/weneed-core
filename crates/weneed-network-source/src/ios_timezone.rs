// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Last-resort device zone lookup when the iOS sandbox hides localtime.
//! Leave the host's Core Foundation cache intact. Hosts that observe timezone
//! changes can publish the new identifier directly.

use std::ffi::{CStr, c_char, c_void};
use std::io;
use std::ptr::NonNull;

const UTF8: u32 = 0x0800_0100;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFTimeZoneCopySystem() -> *mut c_void;
    fn CFTimeZoneGetName(zone: *const c_void) -> *const c_void;
    fn CFStringGetCString(
        string: *const c_void,
        buffer: *mut c_char,
        capacity: isize,
        encoding: u32,
    ) -> u8;
    fn CFRelease(object: *const c_void);
}

struct OwnedZone(NonNull<c_void>);

impl Drop for OwnedZone {
    fn drop(&mut self) {
        // SAFETY: The Copy call handed us exactly one retained reference.
        unsafe { CFRelease(self.0.as_ptr()) };
    }
}

/// Get the system time zone ID without resetting process-wide state.
///
/// # Errors
/// Returns an error for an unavailable, oversized or invalid system name.
pub fn time_zone_id() -> io::Result<String> {
    // SAFETY: No inputs. A successful Copy returns a retained time zone.
    let zone =
        OwnedZone(NonNull::new(unsafe { CFTimeZoneCopySystem() }).ok_or(io::ErrorKind::NotFound)?);
    // SAFETY: The Get result is borrowed from the live zone through conversion.
    let name = unsafe { CFTimeZoneGetName(zone.0.as_ptr()) };
    if name.is_null() {
        return Err(io::ErrorKind::NotFound.into());
    }
    // The routing engine accepts 128 bytes plus the trailing NUL.
    let mut bytes = [0_u8; 129];
    let capacity = isize::try_from(bytes.len()).map_err(io::Error::other)?;
    // SAFETY: The string is live, and the writable buffer has capacity bytes.
    if unsafe { CFStringGetCString(name, bytes.as_mut_ptr().cast(), capacity, UTF8) } == 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let id = CStr::from_bytes_until_nul(&bytes)
        .ok()
        .and_then(|s| s.to_str().ok())
        .filter(|s| !s.is_empty())
        .ok_or(io::ErrorKind::InvalidData)?;
    Ok(id.to_owned())
}
