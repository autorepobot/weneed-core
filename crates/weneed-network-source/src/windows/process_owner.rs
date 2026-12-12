// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Windows TCP/UDP socket process-owner resolution and process resource metrics.

use super::{
    GetLastError, GetTokenInformation, LookupAccountSidW, OpenProcess, OpenProcessToken,
    OwnedWinHandle, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    TOKEN_QUERY_ACCESS, TOKEN_USER_INFO_CLASS,
};
use std::ffi::c_void;
use std::mem::{align_of, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, HANDLE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID,
    MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

const MIB_TCP_STATE_LISTEN: u32 = 2;

#[repr(C)]
struct RawSidAndAttributes {
    sid: *const c_void,
    attributes: u32,
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum WinSocketMatchRank {
    LocalOnly = 1,
    WildcardUdp = 2,
    ListenFallback = 3,
}

pub(crate) fn find_windows_socket_process_owner(
    transport: crate::SocketTransport,
    source: SocketAddr,
    destination: Option<SocketAddr>,
) -> Option<crate::SocketProcessOwner> {
    let pid = match transport {
        crate::SocketTransport::Tcp => find_tcp_pid_windows(source, destination),
        crate::SocketTransport::Udp => find_udp_pid_windows(source),
    }?;
    if pid == 0 {
        return None;
    }

    let mut owner = crate::SocketProcessOwner {
        pid: Some(pid),
        ..Default::default()
    };

    // SAFETY: `OpenProcess` is called with read-only `PROCESS_QUERY_LIMITED_INFORMATION`;
    // null and `INVALID_HANDLE_VALUE` results are rejected by `OwnedWinHandle::new`.
    let raw_proc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if let Some(handle) = OwnedWinHandle::new(raw_proc) {
        if let Some(path) = query_process_image_path(&handle) {
            owner.process_name = crate::extract_process_name(&path, true);
            owner.process_path = Some(path);
        }
        owner.os_user = query_process_token_user(&handle);
    }

    Some(owner)
}

fn query_extended_table_words<F>(mut fetch: F) -> Option<Vec<u64>>
where
    F: FnMut(*mut c_void, *mut u32) -> u32,
{
    let mut size: u32 = 16 * 1024;
    for _ in 0..8 {
        let word_len = usize::try_from(size).ok()?.div_ceil(size_of::<u64>());
        let mut buf = vec![0_u64; word_len];
        let mut cap = size;
        let rc = fetch(buf.as_mut_ptr().cast::<c_void>(), &raw mut cap);
        if rc == NO_ERROR {
            return Some(buf);
        }
        if rc != ERROR_INSUFFICIENT_BUFFER || cap <= size || cap > 64 * 1024 * 1024 {
            return None;
        }
        size = cap;
    }
    None
}

fn port_from_dw(dw: u32) -> u16 {
    u16::from_be(u16::try_from(dw & 0xffff).unwrap_or(0))
}

fn ipv4_from_dw(dw: u32) -> Ipv4Addr {
    Ipv4Addr::from(dw.to_ne_bytes())
}

fn find_tcp_pid_windows(source: SocketAddr, destination: Option<SocketAddr>) -> Option<u32> {
    let mut best: Option<(WinSocketMatchRank, u32)> = None;
    let mut record = |rank: WinSocketMatchRank, pid: u32| {
        if pid == 0 {
            return;
        }
        if best.is_none_or(|(best_rank, _)| rank < best_rank) {
            best = Some((rank, pid));
        }
    };

    if let Some(words) = query_extended_table_words(|ptr, len| {
        // SAFETY: `ptr` points to a writable `u64`-aligned buffer of `*len` bytes and
        // `len` is a valid in/out byte-count pointer.
        unsafe {
            GetExtendedTcpTable(
                ptr,
                len,
                0,
                u32::from(AF_INET),
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        }
    }) && let Some(rows) = tcp4_rows(&words)
    {
        for row in rows {
            if row.dwOwningPid == 0 || port_from_dw(row.dwLocalPort) != source.port() {
                continue;
            }
            let local_ip = IpAddr::V4(ipv4_from_dw(row.dwLocalAddr));
            if local_ip != source.ip() {
                continue;
            }
            if row.dwState == MIB_TCP_STATE_LISTEN {
                record(WinSocketMatchRank::ListenFallback, row.dwOwningPid);
                continue;
            }
            if let Some(dst) = destination {
                let remote_ip = IpAddr::V4(ipv4_from_dw(row.dwRemoteAddr));
                let remote_port = port_from_dw(row.dwRemotePort);
                if remote_ip == dst.ip() && remote_port == dst.port() {
                    return Some(row.dwOwningPid);
                }
            } else {
                record(WinSocketMatchRank::LocalOnly, row.dwOwningPid);
            }
        }
    }

    if let Some(words) = query_extended_table_words(|ptr, len| {
        // SAFETY: `ptr` points to a writable `u64`-aligned buffer of `*len` bytes and
        // `len` is a valid in/out byte-count pointer.
        unsafe {
            GetExtendedTcpTable(
                ptr,
                len,
                0,
                u32::from(AF_INET6),
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        }
    }) && let Some(rows) = tcp6_rows(&words)
    {
        for row in rows {
            if row.dwOwningPid == 0 || port_from_dw(row.dwLocalPort) != source.port() {
                continue;
            }
            let local_ip = IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)).to_canonical();
            if local_ip != source.ip() {
                continue;
            }
            if row.dwState == MIB_TCP_STATE_LISTEN {
                record(WinSocketMatchRank::ListenFallback, row.dwOwningPid);
                continue;
            }
            if let Some(dst) = destination {
                let remote_ip = IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr)).to_canonical();
                let remote_port = port_from_dw(row.dwRemotePort);
                if remote_ip == dst.ip() && remote_port == dst.port() {
                    return Some(row.dwOwningPid);
                }
            } else {
                record(WinSocketMatchRank::LocalOnly, row.dwOwningPid);
            }
        }
    }

    best.map(|(_, pid)| pid)
}

fn find_udp_pid_windows(source: SocketAddr) -> Option<u32> {
    let mut best: Option<(WinSocketMatchRank, u32)> = None;
    let mut record = |rank: WinSocketMatchRank, pid: u32| {
        if pid == 0 {
            return;
        }
        if best.is_none_or(|(best_rank, _)| rank < best_rank) {
            best = Some((rank, pid));
        }
    };

    if matches!(source.ip(), IpAddr::V4(_))
        && let Some(words) = query_extended_table_words(|ptr, len| {
            // SAFETY: `ptr` points to a writable `u64`-aligned buffer of `*len` bytes and
            // `len` is a valid in/out byte-count pointer.
            unsafe {
                GetExtendedUdpTable(ptr, len, 0, u32::from(AF_INET), UDP_TABLE_OWNER_PID, 0)
            }
        })
        && let Some(rows) = udp4_rows(&words)
    {
        for row in rows {
            if row.dwOwningPid == 0 || port_from_dw(row.dwLocalPort) != source.port() {
                continue;
            }
            let local_ip = IpAddr::V4(ipv4_from_dw(row.dwLocalAddr));
            if local_ip == source.ip() {
                return Some(row.dwOwningPid);
            }
            if local_ip.is_unspecified() {
                record(WinSocketMatchRank::WildcardUdp, row.dwOwningPid);
            }
        }
    }

    if let Some(words) = query_extended_table_words(|ptr, len| {
        // SAFETY: `ptr` points to a writable `u64`-aligned buffer of `*len` bytes and
        // `len` is a valid in/out byte-count pointer.
        unsafe { GetExtendedUdpTable(ptr, len, 0, u32::from(AF_INET6), UDP_TABLE_OWNER_PID, 0) }
    }) && let Some(rows) = udp6_rows(&words)
    {
        for row in rows {
            if row.dwOwningPid == 0 || port_from_dw(row.dwLocalPort) != source.port() {
                continue;
            }
            let local_ip = IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)).to_canonical();
            if local_ip == source.ip() {
                return Some(row.dwOwningPid);
            }
            if local_ip.is_unspecified() {
                record(WinSocketMatchRank::WildcardUdp, row.dwOwningPid);
            }
        }
    }

    best.map(|(_, pid)| pid)
}

/// Parses a Win32 `MIB_*TABLE_OWNER_PID` header (`dwNumEntries: u32`) and trailing row array
/// without dereferencing past `words` on empty or truncated buffers.
///
/// # Safety
/// Every bit pattern must be valid for `R` (plain-old-data C row struct).
unsafe fn parse_owner_table_rows<R>(words: &[u64], rows_offset: usize) -> Option<&[R]> {
    const {
        assert!(align_of::<R>() <= align_of::<u64>());
    }
    let total_bytes = size_of_val(words);
    if total_bytes < size_of::<u32>()
        || rows_offset < size_of::<u32>()
        || rows_offset > total_bytes
    {
        return None;
    }
    // SAFETY: `words` is `u64`-aligned and `total_bytes >= size_of::<u32>()`, so the leading
    // `dwNumEntries: u32` field is aligned and readable.
    let count = usize::try_from(unsafe { words.as_ptr().cast::<u32>().read() }).ok()?;
    let base = words.as_ptr().cast::<u8>();
    let needed = count.checked_mul(size_of::<R>())?.checked_add(rows_offset)?;
    if needed > total_bytes {
        return None;
    }
    // SAFETY: `rows_offset <= needed <= total_bytes`, so `base.add(rows_offset)` stays within
    // the `words` allocation (or one-past-the-end when `count == 0`).
    let first = unsafe { base.add(rows_offset) }.cast::<R>();
    if !first.is_aligned() {
        return None;
    }
    // SAFETY: `first` is non-null, aligned for `R`, and `[first, first + count)` lies wholly
    // inside `words`, which is initialized, and the caller guarantees every bit pattern is valid
    // for `R`.
    Some(unsafe { std::slice::from_raw_parts(first, count) })
}

pub(super) fn tcp4_rows(words: &[u64]) -> Option<&[MIB_TCPROW_OWNER_PID]> {
    let offset = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
    // SAFETY: `MIB_TCPROW_OWNER_PID` is a `#[repr(C)]` struct of `u32` fields (all bit patterns valid).
    unsafe { parse_owner_table_rows::<MIB_TCPROW_OWNER_PID>(words, offset) }
}

pub(super) fn tcp6_rows(words: &[u64]) -> Option<&[MIB_TCP6ROW_OWNER_PID]> {
    let offset = std::mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table);
    // SAFETY: `MIB_TCP6ROW_OWNER_PID` is a `#[repr(C)]` struct of `u8`/`u32` fields (all bit patterns valid).
    unsafe { parse_owner_table_rows::<MIB_TCP6ROW_OWNER_PID>(words, offset) }
}

pub(super) fn udp4_rows(words: &[u64]) -> Option<&[MIB_UDPROW_OWNER_PID]> {
    let offset = std::mem::offset_of!(MIB_UDPTABLE_OWNER_PID, table);
    // SAFETY: `MIB_UDPROW_OWNER_PID` is a `#[repr(C)]` struct of `u32` fields (all bit patterns valid).
    unsafe { parse_owner_table_rows::<MIB_UDPROW_OWNER_PID>(words, offset) }
}

pub(super) fn udp6_rows(words: &[u64]) -> Option<&[MIB_UDP6ROW_OWNER_PID]> {
    let offset = std::mem::offset_of!(MIB_UDP6TABLE_OWNER_PID, table);
    // SAFETY: `MIB_UDP6ROW_OWNER_PID` is a `#[repr(C)]` struct of `u8`/`u32` fields (all bit patterns valid).
    unsafe { parse_owner_table_rows::<MIB_UDP6ROW_OWNER_PID>(words, offset) }
}

fn query_process_image_path(process: &OwnedWinHandle) -> Option<String> {
    let mut cap = 2048usize;
    for _ in 0..3 {
        let mut buf = vec![0_u16; cap];
        let mut len = u32::try_from(buf.len()).ok()?;
        // SAFETY: `process.as_raw()` is a live process handle and `buf` holds `len` writable `u16`s.
        let ok = unsafe {
            QueryFullProcessImageNameW(process.as_raw(), 0, buf.as_mut_ptr(), &raw mut len)
        };
        if ok != 0 {
            let written = usize::try_from(len).ok()?.min(buf.len());
            let text = String::from_utf16_lossy(buf.get(..written).unwrap_or_default());
            return (!text.is_empty()).then_some(text);
        }
        // SAFETY: `GetLastError` reads the calling thread's last-error slot with no preconditions.
        if unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER {
            return None;
        }
        cap = cap.saturating_mul(2).min(32_768);
    }
    None
}

fn query_process_token_user(process: &OwnedWinHandle) -> Option<String> {
    use windows_sys::Win32::Security::IsValidSid;

    const {
        assert!(align_of::<RawSidAndAttributes>() <= align_of::<usize>());
    }
    let mut raw_token: HANDLE = null_mut();
    // SAFETY: `process.as_raw()` is a live process handle and `raw_token` is a valid out-pointer.
    if unsafe { OpenProcessToken(process.as_raw(), TOKEN_QUERY_ACCESS, &raw mut raw_token) } == 0 {
        return None;
    }
    let token = OwnedWinHandle::new(raw_token)?;
    let mut needed: u32 = 0;
    // SAFETY: Sizing query with null buffer and zero length writes required byte count to `needed`.
    let _ = unsafe {
        GetTokenInformation(
            token.as_raw(),
            TOKEN_USER_INFO_CLASS,
            null_mut(),
            0,
            &raw mut needed,
        )
    };
    let min_bytes = u32::try_from(size_of::<RawSidAndAttributes>()).ok()?;
    if needed < min_bytes || needed > 64 * 1024 {
        return None;
    }
    let word_len = usize::try_from(needed).ok()?.div_ceil(size_of::<usize>());
    let mut words = vec![0_usize; word_len];
    let buf_bytes = u32::try_from(size_of_val(words.as_slice())).ok()?;
    let mut returned = 0u32;
    // SAFETY: `words` is `usize`-aligned with `buf_bytes` writable bytes; `returned` is a valid out-pointer.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw(),
            TOKEN_USER_INFO_CLASS,
            words.as_mut_ptr().cast::<c_void>(),
            buf_bytes,
            &raw mut returned,
        )
    };
    if ok == 0 || returned < min_bytes || returned > buf_bytes {
        return None;
    }
    // SAFETY: `words` is aligned for `RawSidAndAttributes` and `returned >= size_of::<RawSidAndAttributes>()`.
    let sid = unsafe { (*words.as_ptr().cast::<RawSidAndAttributes>()).sid };
    // SAFETY: `IsValidSid` validates the SID header before passing `sid` to `LookupAccountSidW`.
    if sid.is_null() || unsafe { IsValidSid(sid.cast_mut()) } == 0 {
        return None;
    }

    let mut name_len: u32 = 256;
    let mut domain_len: u32 = 256;
    for _ in 0..2 {
        let mut name_buf = vec![0_u16; usize::try_from(name_len).ok()?];
        let mut domain_buf = vec![0_u16; usize::try_from(domain_len).ok()?];
        let mut sid_use: u32 = 0;
        // SAFETY: `sid` is a validated SID pointer living inside `words`, and `name_buf`/`domain_buf`
        // have capacities matching `name_len` and `domain_len` UTF-16 code units.
        let rc = unsafe {
            LookupAccountSidW(
                null(),
                sid,
                name_buf.as_mut_ptr(),
                &raw mut name_len,
                domain_buf.as_mut_ptr(),
                &raw mut domain_len,
                &raw mut sid_use,
            )
        };
        if rc != 0 {
            let written = usize::try_from(name_len).ok()?.min(name_buf.len());
            let name = String::from_utf16_lossy(name_buf.get(..written).unwrap_or_default());
            return (!name.is_empty()).then_some(name);
        }
        // SAFETY: `GetLastError` reads the calling thread's last-error slot with no preconditions.
        if unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER
            || name_len == 0
            || domain_len == 0
            || name_len > 4096
            || domain_len > 4096
        {
            return None;
        }
    }
    None
}

/// Returns current process resident working set size in bytes on Windows.
#[must_use]
pub fn process_rss_bytes() -> Option<u64> {
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    let mut counters = PROCESS_MEMORY_COUNTERS {
        cb: u32::try_from(size_of::<PROCESS_MEMORY_COUNTERS>()).ok()?,
        PageFaultCount: 0,
        PeakWorkingSetSize: 0,
        WorkingSetSize: 0,
        QuotaPeakPagedPoolUsage: 0,
        QuotaPagedPoolUsage: 0,
        QuotaPeakNonPagedPoolUsage: 0,
        QuotaNonPagedPoolUsage: 0,
        PagefileUsage: 0,
        PeakPagefileUsage: 0,
    };
    // SAFETY: `GetCurrentProcess` returns a pseudo-handle valid for the current process and
    // `counters` has `cb == size_of::<PROCESS_MEMORY_COUNTERS>()`.
    let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &raw mut counters, counters.cb) };
    (ok != 0)
        .then(|| u64::try_from(counters.WorkingSetSize).ok())
        .flatten()
}

/// Returns open OS handle count for the current Windows process.
#[must_use]
pub fn process_open_handles() -> Option<u64> {
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessHandleCount};

    let mut count: u32 = 0;
    // SAFETY: `GetCurrentProcess` returns the current process pseudo-handle and `count` is a valid out-pointer.
    let ok = unsafe { GetProcessHandleCount(GetCurrentProcess(), &raw mut count) };
    (ok != 0).then_some(u64::from(count))
}
