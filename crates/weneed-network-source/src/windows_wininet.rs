// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Typed per-user proxy settings and dynamic `wininet.dll` refresh notifications.
//!
//! `wininet.dll` is NEVER statically linked; it is loaded dynamically via `LoadLibraryExW`
//! with `LOAD_LIBRARY_SEARCH_SYSTEM32` (matching `windows_wlan.rs` DLL-hijack defense) and
//! released via an RAII `FreeLibrary` guard before returning.

use std::ffi::c_void;
use std::io;
use std::ptr::null_mut;

mod registry;
#[doc(hidden)]
pub use registry::{ProxySettings, ProxyText, read_proxy_settings, write_proxy_text};

const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

// Official Win32 `<wininet.h>` option identifiers for system proxy refresh notifications.
const INTERNET_OPTION_REFRESH: u32 = 37;
const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;

const WININET_DLL_NAME: [u16; 12] = [
    b'w' as u16,
    b'i' as u16,
    b'n' as u16,
    b'i' as u16,
    b'n' as u16,
    b'e' as u16,
    b't' as u16,
    b'.' as u16,
    b'd' as u16,
    b'l' as u16,
    b'l' as u16,
    0,
];

const INTERNET_SET_OPTION_W_SYMBOL: &[u8] = b"InternetSetOptionW\0";

type Hmodule = *mut c_void;

// Win32 `<wininet.h>`:
// `BOOL InternetSetOptionW(HINTERNET hInternet, DWORD dwOption, LPVOID lpBuffer, DWORD dwBufferLength);`
type InternetSetOptionWFn =
    unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32) -> i32;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(
        lp_lib_file_name: *const u16,
        h_file: *mut c_void,
        dw_flags: u32,
    ) -> Hmodule;
    fn GetProcAddress(h_module: Hmodule, lp_proc_name: *const u8) -> *const c_void;
    fn FreeLibrary(h_lib_module: Hmodule) -> i32;
}

#[derive(Debug)]
struct OwnedModule(Hmodule);

impl Drop for OwnedModule {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was returned non-null by `LoadLibraryExW`, no live function calls
            // or pointers referencing this module outlive `OwnedModule`, and `FreeLibrary` is
            // called exactly once here.
            unsafe {
                let _ = FreeLibrary(self.0);
            }
        }
    }
}

fn load_system32_module(dll_name_nul: &[u16]) -> io::Result<OwnedModule> {
    let Some((&0, prefix)) = dll_name_nul.split_last() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "DLL name must be NUL-terminated UTF-16",
        ));
    };
    if prefix.is_empty() || prefix.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "DLL name must be non-empty without embedded NUL units",
        ));
    }
    // SAFETY: `dll_name_nul` was validated above as a non-empty NUL-terminated UTF-16 string,
    // `h_file` is `NULL` per Win32 docs, and `LOAD_LIBRARY_SEARCH_SYSTEM32` restricts resolution
    // strictly to `%SystemRoot%\System32` to prevent DLL search-order hijacking.
    let raw_mod = unsafe {
        LoadLibraryExW(
            dll_name_nul.as_ptr(),
            null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if raw_mod.is_null() {
        let os_err = io::Error::last_os_error();
        return Err(io::Error::new(
            os_err.kind(),
            format!("LoadLibraryExW(LOAD_LIBRARY_SEARCH_SYSTEM32) failed: {os_err}"),
        ));
    }
    Ok(OwnedModule(raw_mod))
}

fn resolve_proc(module: &OwnedModule, proc_name_nul: &[u8]) -> io::Result<*const c_void> {
    let Some((&0, prefix)) = proc_name_nul.split_last() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "symbol name must be NUL-terminated ASCII",
        ));
    };
    if prefix.is_empty() || prefix.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "symbol name must be non-empty without embedded NUL bytes",
        ));
    }
    // SAFETY: `module.0` is a live non-null `HMODULE` owned by `module`, and `proc_name_nul`
    // was validated above as a non-empty NUL-terminated byte string.
    let ptr = unsafe { GetProcAddress(module.0, proc_name_nul.as_ptr()) };
    if ptr.is_null() {
        let os_err = io::Error::last_os_error();
        return Err(io::Error::new(
            os_err.kind(),
            format!("GetProcAddress failed: {os_err}"),
        ));
    }
    Ok(ptr)
}

struct WinInetApi {
    _module: OwnedModule,
    set_option: InternetSetOptionWFn,
}

impl WinInetApi {
    fn load() -> io::Result<Self> {
        let module = load_system32_module(&WININET_DLL_NAME)?;
        let proc_ptr = resolve_proc(&module, INTERNET_SET_OPTION_W_SYMBOL)?;
        // SAFETY: `proc_ptr` was resolved non-null from `%SystemRoot%\System32\wininet.dll` by
        // exact constant export name `"InternetSetOptionW"`, matching the documented Win32
        // `<wininet.h>` `extern "system"` signature `(HINTERNET, DWORD, LPVOID, DWORD) -> BOOL`,
        // and `_module` keeps the DLL loaded for the full lifetime of `self`.
        let set_option: InternetSetOptionWFn = unsafe { std::mem::transmute(proc_ptr) };
        Ok(Self {
            _module: module,
            set_option,
        })
    }

    fn set_option_no_buffer(&self, option: u32, option_name: &'static str) -> io::Result<()> {
        // SAFETY: `self.set_option` points to the verified `InternetSetOptionW` symbol inside the
        // loaded `self._module`, and both `INTERNET_OPTION_SETTINGS_CHANGED` (39) and
        // `INTERNET_OPTION_REFRESH` (37) explicitly accept `(NULL, option, NULL, 0)` per Win32
        // WinINet documentation.
        let ok = unsafe { (self.set_option)(null_mut(), option, null_mut(), 0) };
        if ok == 0 {
            let os_err = io::Error::last_os_error();
            return Err(io::Error::new(
                os_err.kind(),
                format!("InternetSetOptionW({option_name}) failed: {os_err}"),
            ));
        }
        Ok(())
    }
}

/// Notifies Windows `WinINet` that per-user Internet Settings proxy registry values changed
/// (`INTERNET_OPTION_SETTINGS_CHANGED` followed by `INTERNET_OPTION_REFRESH`).
///
/// `wininet.dll` is loaded dynamically from `System32` via `LoadLibraryExW` with
/// `LOAD_LIBRARY_SEARCH_SYSTEM32` and freed via RAII `FreeLibrary` before returning.
///
/// # Errors
/// Returns an `io::Error` if `wininet.dll` cannot be loaded from `System32`,
/// `InternetSetOptionW` cannot be resolved, or either `InternetSetOptionW` call returns `FALSE`.
pub fn notify_proxy_settings_changed() -> io::Result<()> {
    let api = WinInetApi::load()?;
    api.set_option_no_buffer(
        INTERNET_OPTION_SETTINGS_CHANGED,
        "INTERNET_OPTION_SETTINGS_CHANGED",
    )?;
    api.set_option_no_buffer(INTERNET_OPTION_REFRESH, "INTERNET_OPTION_REFRESH")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wininet_notify_proxy_settings_changed_succeeds_on_windows() {
        notify_proxy_settings_changed()
            .expect("live WinINet InternetSetOptionW refresh should succeed on Windows");
    }

    #[test]
    fn wininet_loader_degrades_safely_on_missing_dll_symbol_or_invalid_nul() {
        // Negative 1: missing DLL in System32 returns Err cleanly.
        let missing_dll: Vec<u16> = "weneed_nonexistent_wininet_test.dll\0"
            .encode_utf16()
            .collect();
        let err = load_system32_module(&missing_dll)
            .expect_err("missing System32 DLL must fail cleanly");
        assert!(
            err.to_string().contains("LoadLibraryExW"),
            "unexpected missing-DLL error: {err}"
        );

        // Negative 2: valid System32 wininet.dll with missing export returns Err and drops HMODULE cleanly.
        let module = load_system32_module(&WININET_DLL_NAME).expect("wininet.dll loads");
        let err = resolve_proc(&module, b"WeneedNonexistentWinInetExport\0")
            .expect_err("missing WinINet export must fail cleanly");
        assert!(
            err.to_string().contains("GetProcAddress"),
            "unexpected missing-symbol error: {err}"
        );

        // Negative 3: missing trailing NUL / embedded NUL rejected with InvalidInput before FFI.
        let err = load_system32_module(&[u16::from(b'a'), u16::from(b'b')])
            .expect_err("non-NUL-terminated DLL name must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let err = load_system32_module(&[u16::from(b'a'), 0, u16::from(b'b'), 0])
            .expect_err("embedded NUL in DLL name must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let err = resolve_proc(&module, b"InternetSetOptionW")
            .expect_err("non-NUL-terminated symbol name must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let err = resolve_proc(&module, b"Bad\0Name\0")
            .expect_err("embedded NUL in symbol name must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
}
