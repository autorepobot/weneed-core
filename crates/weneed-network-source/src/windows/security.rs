// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Windows named-pipe strict DACL enforcement, system root certificates, and wall clock control.

use super::{
    GetLastError, GetTokenInformation, OpenProcessToken, OwnedWinHandle, TOKEN_QUERY_ACCESS, in_buf,
};
use std::ffi::c_void;
use std::mem::{align_of, size_of};
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{HANDLE, NO_ERROR};

/// Summary of a Windows named pipe object's kernel DACL after verification.
#[allow(
    clippy::struct_excessive_bools,
    reason = "each boolean reports an independent Win32 security-descriptor DACL invariant"
)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PipeDaclReport {
    pub dacl_present: bool,
    pub dacl_protected: bool,
    pub non_null_dacl: bool,
    pub ace_count: u32,
    pub all_sids_strictly_allowed: bool,
}

/// Sets the host OS UTC wall clock via `SetSystemTime` (requires `SE_SYSTEMTIME_NAME` privilege).
///
/// # Errors
/// Returns an error if `unix_ms` is out of range for `SYSTEMTIME` or `SetSystemTime` fails.
pub fn set_system_clock_unix_ms(unix_ms: i64) -> std::io::Result<()> {
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::SystemInformation::SetSystemTime;

    if unix_ms < 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "negative unix timestamp unsupported for SetSystemTime",
        ));
    }
    let total_ms = u64::try_from(unix_ms).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "unix_ms overflow")
    })?;
    let total_secs = total_ms / 1000;
    let millis = u16::try_from(total_ms % 1000).unwrap_or(0);
    let days = i64::try_from(total_secs / 86_400)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "days overflow"))?;
    let secs_of_day = u32::try_from(total_secs % 86_400).unwrap_or(0);
    let hour = u16::try_from(secs_of_day / 3600).unwrap_or(0);
    let minute = u16::try_from((secs_of_day % 3600) / 60).unwrap_or(0);
    let second = u16::try_from(secs_of_day % 60).unwrap_or(0);
    // 1970-01-01 was a Thursday (4, with Sunday = 0).
    let day_of_week = u16::try_from((days + 4).rem_euclid(7)).unwrap_or(0);

    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year_i64 = y + i64::from(m <= 2);
    let year = u16::try_from(year_i64).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "year outside SYSTEMTIME range",
        )
    })?;

    let st = SYSTEMTIME {
        wYear: year,
        wMonth: u16::try_from(m).unwrap_or(1),
        wDayOfWeek: day_of_week,
        wDay: u16::try_from(d).unwrap_or(1),
        wHour: hour,
        wMinute: minute,
        wSecond: second,
        wMilliseconds: millis,
    };
    // SAFETY: `st` is a fully initialized `SYSTEMTIME` value passed by const pointer.
    let ok = unsafe { SetSystemTime(&raw const st) };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Checks `CryptoAPI` EKU property overrides for TLS `serverAuth` / `anyExtendedKeyUsage`.
///
/// # Safety
/// `ctx` must be a valid, non-null `CERT_CONTEXT` pointer owned by an open store.
unsafe fn cert_allows_server_auth(
    ctx: *const windows_sys::Win32::Security::Cryptography::CERT_CONTEXT,
) -> bool {
    use std::ffi::CStr;
    use windows_sys::Win32::Foundation::CRYPT_E_NOT_FOUND;
    use windows_sys::Win32::Security::Cryptography::{
        CERT_FIND_PROP_ONLY_ENHKEY_USAGE_FLAG, CTL_USAGE, CertGetEnhancedKeyUsage,
    };

    const SERVER_AUTH_OID: &CStr = c"1.3.6.1.5.5.7.3.1";
    const ANY_EKU_OID: &CStr = c"2.5.29.37.0";
    const MAX_EKU_BYTES: u32 = 16 * 1024 * 1024;
    const {
        assert!(align_of::<CTL_USAGE>() <= align_of::<u64>());
    }

    let not_found_err = CRYPT_E_NOT_FOUND.cast_unsigned();
    let mut eku_bytes: u32 = 0;
    // SAFETY: `ctx` is a valid `CERT_CONTEXT` pointer and sizing query passes null buffer.
    let ok_size = unsafe {
        CertGetEnhancedKeyUsage(
            ctx,
            CERT_FIND_PROP_ONLY_ENHKEY_USAGE_FLAG,
            null_mut(),
            &raw mut eku_bytes,
        )
    };
    let Ok(min_ctl_bytes) = u32::try_from(size_of::<CTL_USAGE>()) else {
        return false;
    };
    if ok_size == 0 {
        // SAFETY: `GetLastError` reads the calling thread's last-error slot with no preconditions.
        return unsafe { GetLastError() } == not_found_err;
    }
    if eku_bytes < min_ctl_bytes {
        return true;
    }
    if eku_bytes > MAX_EKU_BYTES {
        return false;
    }
    let Ok(eku_usize) = usize::try_from(eku_bytes) else {
        return false;
    };
    let mut buf = vec![0_u64; eku_usize.div_ceil(size_of::<u64>())];
    let mut cap = u32::try_from(size_of_val(buf.as_slice())).unwrap_or(eku_bytes);
    // SAFETY: `buf` is `u64`-aligned (`>= align_of::<CTL_USAGE>()`) with `cap` writable bytes.
    let ok_read = unsafe {
        CertGetEnhancedKeyUsage(
            ctx,
            CERT_FIND_PROP_ONLY_ENHKEY_USAGE_FLAG,
            buf.as_mut_ptr().cast::<CTL_USAGE>(),
            &raw mut cap,
        )
    };
    if ok_read == 0 {
        // SAFETY: `GetLastError` reads the calling thread's last-error slot with no preconditions.
        return unsafe { GetLastError() } == not_found_err;
    }
    let buf_bytes = size_of_val(buf.as_slice());
    if !usize::try_from(cap).is_ok_and(|n| n >= size_of::<CTL_USAGE>() && n <= buf_bytes) {
        return false;
    }
    let start = buf.as_ptr().addr();
    let end = start + buf_bytes;
    // SAFETY: `buf` is aligned and large enough for `CTL_USAGE`, initialized by CryptoAPI.
    let usage = unsafe { &*buf.as_ptr().cast::<CTL_USAGE>() };
    if usage.cUsageIdentifier == 0 {
        // Explicitly disabled for all purposes via CTL/EKU property.
        return false;
    }
    let Ok(oid_count) = usize::try_from(usage.cUsageIdentifier) else {
        return false;
    };
    if oid_count > 4096 || usage.rgpszUsageIdentifier.is_null() {
        return false;
    }
    let Some(table_bytes) = oid_count.checked_mul(size_of::<*mut u8>()) else {
        return false;
    };
    if !usage.rgpszUsageIdentifier.is_aligned()
        || !in_buf(usage.rgpszUsageIdentifier.addr(), table_bytes, start, end)
    {
        return false;
    }
    // SAFETY: `rgpszUsageIdentifier` is non-null, aligned, and all `oid_count` pointers lie inside `buf`.
    let oids = unsafe { std::slice::from_raw_parts(usage.rgpszUsageIdentifier, oid_count) };
    oids.iter().any(|&ptr| {
        if ptr.is_null() {
            return false;
        }
        let addr = ptr.addr();
        if addr < start || addr >= end {
            return false;
        }
        let max_len = end - addr;
        // SAFETY: `[addr, end)` is within the live, initialized `buf` allocation.
        let raw = unsafe { std::slice::from_raw_parts(ptr, max_len) };
        CStr::from_bytes_until_nul(raw)
            .is_ok_and(|cstr| cstr == SERVER_AUTH_OID || cstr == ANY_EKU_OID)
    })
}

/// Enumerates DER-encoded certificates from the Windows `ROOT` system certificate store,
/// filtering out certificates explicitly disabled or restricted away from TLS `ServerAuth`.
///
/// # Errors
/// Returns an error if the Windows `ROOT` certificate store cannot be opened or exceeds safety caps.
pub fn load_windows_system_root_certs() -> std::io::Result<Vec<Vec<u8>>> {
    use windows_sys::Win32::Security::Cryptography::{
        CERT_CONTEXT, CertCloseStore, CertEnumCertificatesInStore, CertFreeCertificateContext,
        CertOpenSystemStoreW, HCERTSTORE, X509_ASN_ENCODING,
    };

    const MAX_CERT_DER_BYTES: u32 = 16 * 1024 * 1024;

    struct StoreGuard(HCERTSTORE);
    impl Drop for StoreGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned store handle from `CertOpenSystemStoreW`.
                unsafe {
                    let _ = CertCloseStore(self.0, 0);
                }
            }
        }
    }

    struct CertContextGuard(*const CERT_CONTEXT);
    impl CertContextGuard {
        fn take(&mut self) -> *const CERT_CONTEXT {
            std::mem::replace(&mut self.0, null())
        }
    }
    impl Drop for CertContextGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned `CERT_CONTEXT` not yet consumed by `CertEnumCertificatesInStore`.
                unsafe {
                    let _ = CertFreeCertificateContext(self.0);
                }
            }
        }
    }

    let root_name: [u16; 5] = [
        u16::from(b'R'),
        u16::from(b'O'),
        u16::from(b'O'),
        u16::from(b'T'),
        0,
    ];
    // SAFETY: `root_name` is a NUL-terminated UTF-16 store name (`"ROOT"`).
    let store = unsafe { CertOpenSystemStoreW(0, root_name.as_ptr()) };
    if store.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    let _store_guard = StoreGuard(store);

    let mut out = Vec::new();
    let mut current = CertContextGuard(null());
    let mut count = 0usize;
    loop {
        let prev = current.take();
        // SAFETY: `store` is open for this loop and `prev` is either null or the previous
        // `CERT_CONTEXT` returned by `CertEnumCertificatesInStore`, which frees `prev` on advance.
        let ctx = unsafe { CertEnumCertificatesInStore(store, prev) };
        if ctx.is_null() {
            break;
        }
        current.0 = ctx;
        count += 1;
        if count > 4096 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Windows ROOT store certificate count exceeded safety cap",
            ));
        }
        if !ctx.is_aligned() {
            continue;
        }
        // SAFETY: `ctx` is non-null, aligned, and live until the next `CertEnumCertificatesInStore` call.
        let ctx_ref = unsafe { &*ctx };
        if (ctx_ref.dwCertEncodingType & X509_ASN_ENCODING) == 0
            || ctx_ref.pbCertEncoded.is_null()
            || ctx_ref.cbCertEncoded == 0
            || ctx_ref.cbCertEncoded > MAX_CERT_DER_BYTES
        {
            continue;
        }

        // SAFETY: `ctx` is a valid `CERT_CONTEXT` owned by the open `store`.
        if unsafe { cert_allows_server_auth(ctx) }
            && let Ok(der_len) = usize::try_from(ctx_ref.cbCertEncoded)
        {
            // SAFETY: `pbCertEncoded` is non-null and valid for `cbCertEncoded` bytes while `ctx` lives.
            let der = unsafe { std::slice::from_raw_parts(ctx_ref.pbCertEncoded, der_len) };
            out.push(der.to_vec());
        }
    }
    Ok(out)
}

fn current_process_allowed_sids() -> std::io::Result<Vec<Vec<u8>>> {
    use windows_sys::Win32::Security::{
        CreateWellKnownSid, EqualSid, GetLengthSid, IsValidSid, PSID, TOKEN_USER, TokenUser,
        WinBuiltinAdministratorsSid, WinLocalSystemSid,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    const {
        assert!(align_of::<TOKEN_USER>() <= align_of::<usize>());
    }

    let mut raw_token: HANDLE = null_mut();
    // SAFETY: `GetCurrentProcess` is always valid and `raw_token` is a valid out-pointer.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY_ACCESS, &raw mut raw_token) } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    let token = OwnedWinHandle::new(raw_token)
        .ok_or_else(|| std::io::Error::other("OpenProcessToken returned null handle"))?;

    let token_user_class = TokenUser.cast_unsigned();
    let min_bytes = u32::try_from(size_of::<TOKEN_USER>())
        .map_err(|_| std::io::Error::other("TOKEN_USER size overflow"))?;
    let mut needed: u32 = 0;
    // SAFETY: Sizing query with null buffer and zero length writes required byte count to `needed`.
    let _ = unsafe {
        GetTokenInformation(
            token.as_raw(),
            token_user_class,
            null_mut(),
            0,
            &raw mut needed,
        )
    };
    if needed < min_bytes || needed > 64 * 1024 {
        return Err(std::io::Error::last_os_error());
    }
    let needed_usize = usize::try_from(needed)
        .map_err(|_| std::io::Error::other("TokenUser size overflow"))?;
    let mut words = vec![0_usize; needed_usize.div_ceil(size_of::<usize>())];
    let buf_bytes = u32::try_from(size_of_val(words.as_slice()))
        .map_err(|_| std::io::Error::other("TokenUser buffer size overflow"))?;
    let mut returned: u32 = 0;
    // SAFETY: `words` is `usize`-aligned (`>= align_of::<TOKEN_USER>()`) with `buf_bytes` writable bytes.
    if unsafe {
        GetTokenInformation(
            token.as_raw(),
            token_user_class,
            words.as_mut_ptr().cast::<c_void>(),
            buf_bytes,
            &raw mut returned,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    if returned < min_bytes || returned > buf_bytes {
        return Err(std::io::Error::other("TokenUser returned truncated buffer"));
    }
    let start = words.as_ptr().addr();
    let end = start + size_of_val(words.as_slice());
    // SAFETY: `words` is aligned and initialized for `TOKEN_USER`.
    let user_sid: PSID = unsafe { (*words.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    // SAFETY: `IsValidSid` validates the SID before `GetLengthSid` (required by Win32 contract).
    if user_sid.is_null() || unsafe { IsValidSid(user_sid) } == 0 {
        return Err(std::io::Error::other("process TokenUser SID is invalid"));
    }
    // SAFETY: `user_sid` passed `IsValidSid`.
    let user_sid_len = usize::try_from(unsafe { GetLengthSid(user_sid) })
        .map_err(|_| std::io::Error::other("invalid process TokenUser SID length"))?;
    if user_sid_len == 0 || user_sid_len > 256 || !in_buf(user_sid.addr(), user_sid_len, start, end)
    {
        return Err(std::io::Error::other("invalid process TokenUser SID length"));
    }
    // SAFETY: `[user_sid, user_sid + user_sid_len)` lies inside the live `words` allocation.
    let user_bytes =
        unsafe { std::slice::from_raw_parts(user_sid.cast::<u8>(), user_sid_len) }.to_vec();

    let mut sids = vec![user_bytes];
    for well_known in [WinLocalSystemSid, WinBuiltinAdministratorsSid] {
        let mut buf = vec![0_u8; 256];
        let mut cb = u32::try_from(buf.len()).unwrap_or(256);
        // SAFETY: `buf` has `cb` writable bytes for `CreateWellKnownSid`.
        let created = unsafe {
            CreateWellKnownSid(
                well_known,
                null_mut(),
                buf.as_mut_ptr().cast::<c_void>(),
                &raw mut cb,
            )
        };
        let Ok(cb_usize) = usize::try_from(cb) else {
            continue;
        };
        if created != 0 && cb_usize > 0 && cb_usize <= buf.len() {
            buf.truncate(cb_usize);
            // SAFETY: `buf` holds the SID just written by `CreateWellKnownSid`.
            if unsafe { IsValidSid(buf.as_mut_ptr().cast::<c_void>()) } == 0 {
                continue;
            }
            let already = sids.iter().any(|existing| {
                // SAFETY: Both `existing` and `buf` contain validated SIDs (`EqualSid` does not mutate them).
                unsafe {
                    EqualSid(
                        existing.as_ptr().cast::<c_void>().cast_mut(),
                        buf.as_ptr().cast::<c_void>().cast_mut(),
                    ) != 0
                }
            });
            if !already {
                sids.push(buf);
            }
        }
    }
    Ok(sids)
}

fn build_explicit_strict_acl(sids: &[Vec<u8>]) -> std::io::Result<Vec<u32>> {
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, AddAccessAllowedAce, InitializeAcl,
    };
    use windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS;

    const {
        assert!(align_of::<ACL>() <= align_of::<u32>());
    }
    let ace_fixed = size_of::<ACCESS_ALLOWED_ACE>() - size_of::<u32>();
    let mut acl_bytes = size_of::<ACL>();
    for sid in sids {
        acl_bytes = acl_bytes.saturating_add(ace_fixed).saturating_add(sid.len());
    }
    let word_len = acl_bytes.div_ceil(4).max(16);
    let mut acl_buf = vec![0_u32; word_len];
    let acl_len_u32 = u32::try_from(word_len * 4)
        .map_err(|_| std::io::Error::other("strict pipe ACL size overflow"))?;
    let acl_ptr = acl_buf.as_mut_ptr().cast::<ACL>();
    // SAFETY: `acl_buf` is 4-byte aligned (`>= align_of::<ACL>()`) and has `acl_len_u32` writable bytes.
    if unsafe { InitializeAcl(acl_ptr, acl_len_u32, ACL_REVISION) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    for sid in sids {
        // SAFETY: `acl_ptr` was initialized by `InitializeAcl` with room for every SID in `sids`,
        // and each `sid` is a validated SID byte buffer not mutated by `AddAccessAllowedAce`.
        if unsafe {
            AddAccessAllowedAce(
                acl_ptr,
                ACL_REVISION,
                FILE_ALL_ACCESS,
                sid.as_ptr().cast::<c_void>().cast_mut(),
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(acl_buf)
}

/// Creates a Windows named pipe instance under a thread-impersonated strict `TokenDefaultDacl`
/// (`CurrentUser`, `SYSTEM`, `BUILTIN\Administrators` ONLY — zero race window), then enforces
/// a protected explicit DACL via `SetSecurityInfo` and verifies it via `GetSecurityInfo`.
///
/// # Errors
/// Returns an error if impersonation, pipe creation, DACL enforcement, or DACL verification fails.
pub fn create_with_strict_pipe_dacl<T, F, H>(mut create_fn: F, handle_fn: H) -> std::io::Result<T>
where
    F: FnMut() -> std::io::Result<T>,
    H: Fn(&T) -> std::os::windows::io::BorrowedHandle<'_>,
{
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Security::Authorization::{SE_KERNEL_OBJECT, SetSecurityInfo};
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, ImpersonateSelf, PROTECTED_DACL_SECURITY_INFORMATION,
        RevertToSelf, SecurityImpersonation, SetTokenInformation, TOKEN_ADJUST_DEFAULT,
        TOKEN_DEFAULT_DACL, TOKEN_QUERY, TokenDefaultDacl,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

    struct RevertGuard;
    impl Drop for RevertGuard {
        fn drop(&mut self) {
            // SAFETY: Paired with a successful `ImpersonateSelf` call on the current thread.
            unsafe {
                let _ = RevertToSelf();
            }
        }
    }

    let sids = current_process_allowed_sids()?;
    let mut acl_buf = build_explicit_strict_acl(&sids)?;
    let acl_ptr = acl_buf.as_mut_ptr().cast::<ACL>();

    // SAFETY: `ImpersonateSelf(SecurityImpersonation)` creates an impersonation token on this thread,
    // unconditionally reverted by `revert_guard`.
    if unsafe { ImpersonateSelf(SecurityImpersonation) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let revert_guard = RevertGuard;

    let mut raw_thread_token: HANDLE = null_mut();
    // SAFETY: `GetCurrentThread` is valid for this thread and `raw_thread_token` is a valid out-pointer.
    if unsafe {
        OpenThreadToken(
            GetCurrentThread(),
            TOKEN_ADJUST_DEFAULT | TOKEN_QUERY,
            1,
            &raw mut raw_thread_token,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    let thread_token = OwnedWinHandle::new(raw_thread_token)
        .ok_or_else(|| std::io::Error::other("OpenThreadToken returned null handle"))?;

    let default_dacl = TOKEN_DEFAULT_DACL {
        DefaultDacl: acl_ptr,
    };
    let dacl_info_len = u32::try_from(size_of::<TOKEN_DEFAULT_DACL>())
        .map_err(|_| std::io::Error::other("TOKEN_DEFAULT_DACL size overflow"))?;
    // SAFETY: `thread_token` is open with `TOKEN_ADJUST_DEFAULT`, `default_dacl` is initialized,
    // and `acl_buf` remains live through `SetTokenInformation`.
    if unsafe {
        SetTokenInformation(
            thread_token.as_raw(),
            TokenDefaultDacl,
            (&raw const default_dacl).cast::<c_void>(),
            dacl_info_len,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }

    let created = create_fn()
        .map_err(|e| std::io::Error::new(e.kind(), format!("pipe create_fn failed: {e}")))?;
    drop(thread_token);
    drop(revert_guard);

    let raw_pipe_handle = handle_fn(&created).as_raw_handle();
    // SAFETY: `raw_pipe_handle` is borrowed live from `created` and `acl_ptr` points to the live `acl_buf`.
    let set_rc = unsafe {
        SetSecurityInfo(
            raw_pipe_handle,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            acl_ptr,
            null_mut(),
        )
    };
    if set_rc != NO_ERROR {
        return Err(std::io::Error::new(
            std::io::Error::from_raw_os_error(set_rc.cast_signed()).kind(),
            format!("SetSecurityInfo on pipe failed: Win32={set_rc}"),
        ));
    }

    verify_strict_pipe_dacl(handle_fn(&created))?;
    Ok(created)
}

/// Creates a Windows named pipe instance with an atomic explicit protected DACL passed via
/// `SECURITY_ATTRIBUTES` (`CurrentUser`, `SYSTEM`, `BUILTIN\Administrators` ONLY — zero race
/// window and no thread impersonation requirement), reinforces `SE_DACL_PROTECTED` when needed,
/// and verifies the resulting kernel DACL via `verify_strict_pipe_dacl`.
///
/// # Errors
/// Returns an error if building the security descriptor, creating the pipe, or verifying the DACL fails.
pub fn create_with_strict_pipe_security_attributes<T, F, H>(
    mut create_fn: F,
    handle_fn: H,
) -> std::io::Result<T>
where
    F: FnMut(*mut c_void) -> std::io::Result<T>,
    H: Fn(&T) -> std::os::windows::io::BorrowedHandle<'_>,
{
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Security::Authorization::{SE_KERNEL_OBJECT, SetSecurityInfo};
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, InitializeSecurityDescriptor,
        PROTECTED_DACL_SECURITY_INFORMATION, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES,
        SECURITY_DESCRIPTOR, SetSecurityDescriptorControl, SetSecurityDescriptorDacl,
    };

    const SECURITY_DESCRIPTOR_REVISION: u32 = 1;

    let sids = current_process_allowed_sids()?;
    let mut acl_buf = build_explicit_strict_acl(&sids)?;
    let acl_ptr = acl_buf.as_mut_ptr().cast::<ACL>();

    let mut sd = SECURITY_DESCRIPTOR::default();
    let sd_ptr = (&raw mut sd).cast::<c_void>();
    // SAFETY: `sd` is an owned, aligned `SECURITY_DESCRIPTOR` on the stack.
    if unsafe { InitializeSecurityDescriptor(sd_ptr, SECURITY_DESCRIPTOR_REVISION) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `sd_ptr` was initialized above and `acl_buf` remains live for the duration of `sd`.
    if unsafe { SetSecurityDescriptorDacl(sd_ptr, 1, acl_ptr.cast_const(), 0) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `sd_ptr` is an initialized absolute security descriptor.
    if unsafe { SetSecurityDescriptorControl(sd_ptr, SE_DACL_PROTECTED, SE_DACL_PROTECTED) } == 0 {
        return Err(std::io::Error::last_os_error());
    }

    let mut sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>())
            .map_err(|_| std::io::Error::other("SECURITY_ATTRIBUTES size overflow"))?,
        lpSecurityDescriptor: sd_ptr,
        bInheritHandle: 0,
    };
    let created = create_fn((&raw mut sa).cast::<c_void>())?;

    let handle = handle_fn(&created);
    let report = inspect_pipe_dacl_allowed_sids(handle)?;
    if !report.dacl_protected {
        // SAFETY: `handle` is live for this call and `acl_ptr` points to the live `acl_buf`.
        let set_rc = unsafe {
            SetSecurityInfo(
                handle.as_raw_handle(),
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                acl_ptr,
                null_mut(),
            )
        };
        if set_rc != NO_ERROR {
            return Err(std::io::Error::new(
                std::io::Error::from_raw_os_error(set_rc.cast_signed()).kind(),
                format!("SetSecurityInfo on pipe failed: Win32={set_rc}"),
            ));
        }
    }

    verify_strict_pipe_dacl(handle)?;
    Ok(created)
}

/// Validates every ACE in `dacl` is an `ACCESS_ALLOWED_ACE` whose SID belongs to `allowed`.
///
/// # Safety
/// `dacl` must be a valid, non-null `ACL` pointer belonging to a live security descriptor, and
/// every slice in `allowed` must hold a validated Win32 SID.
unsafe fn verify_dacl_aces(
    dacl: *mut windows_sys::Win32::Security::ACL,
    allowed: &[Vec<u8>],
) -> std::io::Result<(u32, bool)> {
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL_SIZE_INFORMATION, AclSizeInformation, EqualSid,
        GetAce, GetAclInformation, IsValidSid,
    };

    let mut size_info = ACL_SIZE_INFORMATION::default();
    let size_info_len = u32::try_from(size_of::<ACL_SIZE_INFORMATION>())
        .map_err(|_| std::io::Error::other("ACL_SIZE_INFORMATION size overflow"))?;
    // SAFETY: `dacl` is valid and `size_info` is writable for `size_info_len` bytes.
    if unsafe {
        GetAclInformation(
            dacl,
            (&raw mut size_info).cast::<c_void>(),
            size_info_len,
            AclSizeInformation,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }

    let mut all_ok = size_info.AceCount > 0;
    for idx in 0..size_info.AceCount {
        let mut ace_ptr: *mut c_void = null_mut();
        // SAFETY: `dacl` is live and `idx < size_info.AceCount`.
        if unsafe { GetAce(dacl, idx, &raw mut ace_ptr) } == 0 || ace_ptr.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let header_ptr = ace_ptr.cast::<ACE_HEADER>();
        if !header_ptr.is_aligned() {
            all_ok = false;
            break;
        }
        // SAFETY: `GetAce` returned a valid ACE inside `dacl` beginning with `ACE_HEADER`.
        let header = unsafe { &*header_ptr };
        // Must be ACCESS_ALLOWED_ACE_TYPE (0) and large enough to hold `ACCESS_ALLOWED_ACE`.
        if header.AceType != 0
            || usize::from(header.AceSize) < size_of::<ACCESS_ALLOWED_ACE>()
            || !ace_ptr.cast::<ACCESS_ALLOWED_ACE>().is_aligned()
        {
            all_ok = false;
            break;
        }
        // SAFETY: `header.AceType == 0`, `AceSize >= size_of::<ACCESS_ALLOWED_ACE>()`, and aligned.
        let ace = unsafe { &*ace_ptr.cast::<ACCESS_ALLOWED_ACE>() };
        let sid_ptr = (&raw const ace.SidStart).cast::<c_void>().cast_mut();
        // SAFETY: `IsValidSid` validates the ACE SID before `EqualSid` dereferences it.
        if unsafe { IsValidSid(sid_ptr) } == 0 {
            all_ok = false;
            break;
        }
        let is_allowed = allowed.iter().any(|ok_sid| {
            // SAFETY: Both `sid_ptr` and `ok_sid` passed `IsValidSid` and are not mutated by `EqualSid`.
            unsafe { EqualSid(sid_ptr, ok_sid.as_ptr().cast::<c_void>().cast_mut()) != 0 }
        });
        if !is_allowed {
            all_ok = false;
            break;
        }
    }
    Ok((size_info.AceCount, all_ok))
}

/// Inspects a Windows named pipe handle's DACL and checks whether every ACE SID is strictly
/// in `{CurrentUser, LocalSystem, BuiltinAdministrators}`.
///
/// # Errors
/// Returns an error if querying the kernel security descriptor or its ACL entries fails.
pub fn inspect_pipe_dacl_allowed_sids(
    handle: std::os::windows::io::BorrowedHandle<'_>,
) -> std::io::Result<PipeDaclReport> {
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorControl, PSECURITY_DESCRIPTOR,
        SE_DACL_PRESENT, SE_DACL_PROTECTED,
    };

    struct LocalSdGuard(PSECURITY_DESCRIPTOR);
    impl Drop for LocalSdGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `GetSecurityInfo` and must be freed via `LocalFree`.
                unsafe {
                    let _ = LocalFree(self.0);
                }
            }
        }
    }

    let allowed = current_process_allowed_sids()?;
    let mut dacl: *mut ACL = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `handle` is a borrowed live kernel handle and `dacl`/`sd` are valid out-pointers.
    let rc = unsafe {
        GetSecurityInfo(
            handle.as_raw_handle(),
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &raw mut dacl,
            null_mut(),
            &raw mut sd,
        )
    };
    if rc != NO_ERROR {
        return Err(std::io::Error::from_raw_os_error(rc.cast_signed()));
    }
    let _sd_guard = LocalSdGuard(sd);
    if sd.is_null() {
        return Err(std::io::Error::other(
            "GetSecurityInfo succeeded with null security descriptor",
        ));
    }

    let mut control: u16 = 0;
    let mut rev: u32 = 0;
    // SAFETY: `sd` is non-null and owned by `_sd_guard`; `control`/`rev` are valid out-pointers.
    if unsafe { GetSecurityDescriptorControl(sd, &raw mut control, &raw mut rev) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let dacl_present = (control & SE_DACL_PRESENT) != 0;
    let dacl_protected = (control & SE_DACL_PROTECTED) != 0;
    if !dacl_present || dacl.is_null() {
        return Ok(PipeDaclReport {
            dacl_present,
            dacl_protected,
            non_null_dacl: false,
            ace_count: 0,
            all_sids_strictly_allowed: false,
        });
    }

    // SAFETY: `dacl` is non-null inside the live `_sd_guard` security descriptor and `allowed`
    // holds SIDs validated by `current_process_allowed_sids`.
    let (ace_count, all_ok) = unsafe { verify_dacl_aces(dacl, &allowed) }?;

    Ok(PipeDaclReport {
        dacl_present,
        dacl_protected,
        non_null_dacl: true,
        ace_count,
        all_sids_strictly_allowed: all_ok,
    })
}

/// Fail-closed check ensuring a Windows named pipe has a non-null, explicit strict DACL.
///
/// # Errors
/// Returns `PermissionDenied` if the pipe lacks an explicit strict DACL, or an OS error if inspection fails.
pub fn verify_strict_pipe_dacl(
    handle: std::os::windows::io::BorrowedHandle<'_>,
) -> std::io::Result<()> {
    let report = inspect_pipe_dacl_allowed_sids(handle)?;
    if !report.dacl_present || !report.non_null_dacl || report.ace_count == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "named pipe lacks an explicit non-null DACL",
        ));
    }
    if !report.all_sids_strictly_allowed {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "named pipe DACL permits non-privileged SIDs (Expected CurrentUser/SYSTEM/Administrators only)",
        ));
    }
    Ok(())
}
