// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Read Android's timezone without a child process or a hard API-26 import.

use std::ffi::{CStr, c_char, c_int, c_void};
use std::io;

type Callback = unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char, u32);
type ReadProperty = unsafe extern "C" fn(*const c_void, Callback, *mut c_void);

unsafe extern "C" {
    fn __system_property_find(name: *const c_char) -> *const c_void;
    fn __system_property_read(
        property: *const c_void,
        name: *mut c_char,
        value: *mut c_char,
    ) -> c_int;
}

#[link(name = "dl")]
unsafe extern "C" {
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
}

unsafe extern "C" fn copy_property(
    cookie: *mut c_void,
    _name: *const c_char,
    value: *const c_char,
    _serial: u32,
) {
    if !value.is_null() {
        // SAFETY: Bionic provides a NUL-terminated value for the synchronous callback.
        let value = unsafe { CStr::from_ptr(value) };
        // SAFETY: The only caller passes an exclusive, live Option<String> as its cookie.
        unsafe { *cookie.cast::<Option<String>>() = value.to_str().ok().map(str::to_owned) };
    }
}

/// Return the device SDK, independent of the application's target or minimum SDK.
#[must_use]
pub fn device_api_level() -> Option<u32> {
    property_value(c"ro.build.version.sdk").ok()?.parse().ok()
}

/// # Errors
/// Reports an unavailable or invalid system timezone property.
pub fn time_zone_id() -> io::Result<String> {
    property_value(c"persist.sys.timezone")
}

fn property_value(name: &CStr) -> io::Result<String> {
    // SAFETY: The name is NUL-terminated and Bionic owns the returned property.
    let property = unsafe { __system_property_find(name.as_ptr()) };
    if property.is_null() {
        return Err(io::ErrorKind::NotFound.into());
    }
    // Android's RTLD_DEFAULT is NULL on LP64 and (void*)-1 on LP32.
    #[cfg(target_pointer_width = "64")]
    let default_handle = std::ptr::null_mut();
    #[cfg(target_pointer_width = "32")]
    let default_handle = std::ptr::without_provenance_mut(usize::MAX);
    // SAFETY: The symbol is static and the pseudo-handle is RTLD_DEFAULT for this ABI.
    let symbol = unsafe { dlsym(default_handle, c"__system_property_read_callback".as_ptr()) };
    if symbol.is_null() {
        // Pre-O Bionic has no callback. Its public reader accepts a null name
        // output and writes at most PROP_VALUE_MAX bytes including the NUL.
        let mut value = [0_u8; 92];
        // SAFETY: The live property came from Bionic and the buffer covers
        // the full legacy value limit, regardless of c_char signedness.
        let count = unsafe {
            __system_property_read(property, std::ptr::null_mut(), value.as_mut_ptr().cast())
        };
        let length = usize::try_from(count).map_err(|_| io::ErrorKind::InvalidData)?;
        if length == 0 || value.get(length) != Some(&0) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        return std::str::from_utf8(&value[..length])
            .map(str::to_owned)
            .map_err(|_| io::ErrorKind::InvalidData.into());
    }
    // SAFETY: dlsym returned the Bionic function with this exact NDK signature.
    // A runtime lookup keeps the binary loadable on Android before API 26.
    let read = unsafe { std::mem::transmute::<*mut c_void, ReadProperty>(symbol) };
    let mut value: Option<String> = None;
    // SAFETY: The callback is synchronous and receives the same exclusive output pointer.
    unsafe { read(property, copy_property, (&raw mut value).cast()) };
    value
        .filter(|s| !s.is_empty())
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}
