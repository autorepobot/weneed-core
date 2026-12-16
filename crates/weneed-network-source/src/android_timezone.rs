// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Read Android's timezone without a child process or a hard API-26 import.

use std::ffi::{CStr, c_char, c_void};
use std::io;

type Callback = unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char, u32);
type ReadProperty = unsafe extern "C" fn(*const c_void, Callback, *mut c_void);

unsafe extern "C" {
    fn __system_property_find(name: *const c_char) -> *const c_void;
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

/// # Errors
/// Reports missing API support or an unavailable property. Hosts may supply
/// their own timezone even on releases older than Android O.
pub fn time_zone_id() -> io::Result<String> {
    // Android's RTLD_DEFAULT is NULL on LP64 and (void*)-1 on LP32.
    #[cfg(target_pointer_width = "64")]
    let default_handle = std::ptr::null_mut();
    #[cfg(target_pointer_width = "32")]
    let default_handle = std::ptr::without_provenance_mut(usize::MAX);
    // SAFETY: The symbol is static and the pseudo-handle is RTLD_DEFAULT for this ABI.
    let symbol = unsafe { dlsym(default_handle, c"__system_property_read_callback".as_ptr()) };
    if symbol.is_null() {
        return Err(io::ErrorKind::Unsupported.into());
    }
    // SAFETY: dlsym returned the Bionic function with this exact NDK signature.
    // A runtime lookup keeps the binary loadable on Android before API 26.
    let read = unsafe { std::mem::transmute::<*mut c_void, ReadProperty>(symbol) };
    // SAFETY: This C string is static and Bionic owns the returned property.
    let property = unsafe { __system_property_find(c"persist.sys.timezone".as_ptr()) };
    if property.is_null() {
        return Err(io::ErrorKind::NotFound.into());
    }
    let mut value: Option<String> = None;
    // SAFETY: The callback is synchronous and receives the same exclusive output pointer.
    unsafe { read(property, copy_property, (&raw mut value).cast()) };
    value
        .filter(|s| !s.is_empty())
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}
