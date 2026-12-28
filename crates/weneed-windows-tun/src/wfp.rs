// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::ffi::c_void;
use std::io;
use std::marker::PhantomData;
use std::mem::size_of;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, FreeLibrary, HMODULE, NO_ERROR};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::core::GUID;

use crate::AdapterGuid;

mod condition_sets;

const RPC_C_AUTHN_WINNT: u32 = 10;
const FWPM_SESSION_FLAG_DYNAMIC: u32 = 1;
const FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT: u32 = 8;

const FWP_UINT8: u32 = 1;
const FWP_UINT16: u32 = 2;
const FWP_UINT32: u32 = 3;
const FWP_UINT64: u32 = 4;
const FWP_BYTE_BLOB_TYPE: u32 = 12;
const FWP_SECURITY_DESCRIPTOR_TYPE: u32 = 14;
const FWP_V4_ADDR_MASK: u32 = 0x0100;
const FWP_V6_ADDR_MASK: u32 = 0x0101;
const FWP_RANGE_TYPE: u32 = 0x0102;

const FWP_MATCH_EQUAL: u32 = 0;
const FWP_MATCH_RANGE: u32 = 5;
const FWP_MATCH_FLAGS_ALL_SET: u32 = 6;

const FWP_CONDITION_FLAG_IS_LOOPBACK: u32 = 1;

const FWP_ACTION_BLOCK: u32 = 0x1001;
const FWP_ACTION_PERMIT: u32 = 0x1002;

const SDDL_REVISION_1: u32 = 1;
const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;

const IPPROTO_ICMP: u8 = 1;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMPV6: u8 = 58;

// Wait weights within our highest-priority sublayer: higher wins.
const WEIGHT_ALL_EXCEPT_LAN: u8 = 0;
const WEIGHT_LAN: u8 = 1;
const WEIGHT_DNS_CLIENT: u8 = 2;
const WEIGHT_LOCAL_LINK: u8 = 3;
const WEIGHT_BLOCK: u8 = 4;
const WEIGHT_PERMIT: u8 = 5;
const WEIGHT_CORE: u8 = 6;

const FWPM_LAYER_ALE_AUTH_CONNECT_V4: GUID = GUID {
    data1: 0xc38d_57d1,
    data2: 0x05a7,
    data3: 0x4c33,
    data4: [0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82],
};
const FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4: GUID = GUID {
    data1: 0xe1cd_9fe7,
    data2: 0xf4b5,
    data3: 0x4273,
    data4: [0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50],
};
const FWPM_LAYER_ALE_AUTH_CONNECT_V6: GUID = GUID {
    data1: 0x4a72_393b,
    data2: 0x319f,
    data3: 0x44bc,
    data4: [0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4],
};
const FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6: GUID = GUID {
    data1: 0xa3b4_2c97,
    data2: 0x9f04,
    data3: 0x4672,
    data4: [0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f],
};

const FWPM_CONDITION_FLAGS: GUID = GUID {
    data1: 0x632c_e23b,
    data2: 0x5167,
    data3: 0x435c,
    data4: [0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c],
};
const FWPM_CONDITION_IP_ARRIVAL_INTERFACE: GUID = GUID {
    data1: 0x618a_9b6d,
    data2: 0x386b,
    data3: 0x4136,
    data4: [0xad, 0x6e, 0xb5, 0x15, 0x87, 0xcf, 0xb1, 0xcd],
};
const FWPM_CONDITION_IP_LOCAL_INTERFACE: GUID = GUID {
    data1: 0x4cd6_2a49,
    data2: 0x59c3,
    data3: 0x4969,
    data4: [0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4],
};
const FWPM_CONDITION_IP_LOCAL_PORT: GUID = GUID {
    data1: 0x0c1b_a1af,
    data2: 0x5765,
    data3: 0x453f,
    data4: [0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b],
};
const FWPM_CONDITION_IP_NEXTHOP_INTERFACE: GUID = GUID {
    data1: 0x93ae_8f5b,
    data2: 0x7f6f,
    data3: 0x4719,
    data4: [0x98, 0xc8, 0x14, 0xe9, 0x74, 0x29, 0xef, 0x04],
};
const FWPM_CONDITION_IP_PROTOCOL: GUID = GUID {
    data1: 0x3971_ef2b,
    data2: 0x623e,
    data3: 0x4f9a,
    data4: [0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7],
};
const FWPM_CONDITION_IP_REMOTE_ADDRESS: GUID = GUID {
    data1: 0xb235_ae9a,
    data2: 0x1d64,
    data3: 0x49b8,
    data4: [0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45],
};
const FWPM_CONDITION_IP_REMOTE_PORT: GUID = GUID {
    data1: 0xc35a_604d,
    data2: 0xd22b,
    data3: 0x4e1a,
    data4: [0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b],
};
const FWPM_CONDITION_ALE_APP_ID: GUID = GUID {
    data1: 0xd78e_1e87,
    data2: 0x8644,
    data3: 0x4ea5,
    data4: [0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71],
};
const FWPM_CONDITION_ALE_USER_ID: GUID = GUID {
    data1: 0xaf04_3a0a,
    data2: 0xb34d,
    data3: 0x4f86,
    data4: [0x97, 0x9c, 0xc9, 0x03, 0x71, 0xaf, 0x6e, 0x66],
};

const DNS_CLIENT_SDDL: &str =
    "O:SYG:SYD:(A;;CCRC;;;S-1-5-80-859482183-879914841-863379149-1145462774-2388618682)";

const LAN_IPV4_PREFIXES: [WfpIpv4Prefix; 6] = [
    WfpIpv4Prefix { addr: Ipv4Addr::new(10, 0, 0, 0), prefix_len: 8 },
    WfpIpv4Prefix { addr: Ipv4Addr::new(172, 16, 0, 0), prefix_len: 12 },
    WfpIpv4Prefix { addr: Ipv4Addr::new(192, 168, 0, 0), prefix_len: 16 },
    WfpIpv4Prefix { addr: Ipv4Addr::new(169, 254, 0, 0), prefix_len: 16 },
    WfpIpv4Prefix { addr: Ipv4Addr::new(224, 0, 0, 0), prefix_len: 4 },
    WfpIpv4Prefix { addr: Ipv4Addr::BROADCAST, prefix_len: 32 },
];

const LAN_IPV6_PREFIXES: [WfpIpv6Prefix; 4] = [
    WfpIpv6Prefix { addr: Ipv6Addr::LOCALHOST, prefix_len: 128 },
    WfpIpv6Prefix { addr: Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), prefix_len: 7 },
    WfpIpv6Prefix { addr: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), prefix_len: 10 },
    WfpIpv6Prefix { addr: Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), prefix_len: 8 },
];

const NDP_ICMPV6_TYPES: [u16; 9] = [130, 131, 132, 133, 134, 135, 136, 137, 143];

type FwpmEngineOpen0Fn = unsafe extern "system" fn(
    *const u16,
    u32,
    *const c_void,
    *const FwpmSession0,
    *mut *mut c_void,
) -> u32;
type FwpmEngineClose0Fn = unsafe extern "system" fn(*mut c_void) -> u32;
type FwpmTransactionBegin0Fn = unsafe extern "system" fn(*mut c_void, u32) -> u32;
type FwpmTransactionCommit0Fn = unsafe extern "system" fn(*mut c_void) -> u32;
type FwpmTransactionAbort0Fn = unsafe extern "system" fn(*mut c_void) -> u32;
type FwpmSubLayerAdd0Fn =
    unsafe extern "system" fn(*mut c_void, *const FwpmSubLayer0, *mut c_void) -> u32;
type FwpmSubLayerGetByKey0Fn =
    unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut FwpmSubLayer0) -> u32;
type FwpmFilterAdd0Fn =
    unsafe extern "system" fn(*mut c_void, *const FwpmFilter0, *mut c_void, *mut u64) -> u32;
type FwpmGetAppIdFromFileName0Fn =
    unsafe extern "system" fn(*const u16, *mut *mut FwpByteBlob) -> u32;
type FwpmFreeMemory0Fn = unsafe extern "system" fn(*mut *mut c_void);

type ConvertStringSecurityDescriptorToSecurityDescriptorWFn =
    unsafe extern "system" fn(*const u16, u32, *mut *mut c_void, *mut u32) -> i32;
type LocalFreeFn = unsafe extern "system" fn(*mut c_void) -> *mut c_void;
type DnsFlushResolverCacheFn = unsafe extern "system" fn() -> i32;

#[repr(C)]
#[derive(Clone, Copy)]
struct FwpByteBlob {
    size: u32,
    data: *mut u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FwpValue0 {
    typ: u32,
    value: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FwpRange0 {
    value_low: FwpValue0,
    value_high: FwpValue0,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FwpV4AddrAndMask {
    addr: u32,
    mask: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FwpV6AddrAndMask {
    addr: [u8; 16],
    prefix_len: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FwpmDisplayData0 {
    name: *const u16,
    description: *const u16,
}

#[repr(C)]
struct FwpmSession0 {
    session_key: GUID,
    display_data: FwpmDisplayData0,
    flags: u32,
    txn_wait_timeout_in_msec: u32,
    process_id: u32,
    sid: *mut c_void,
    username: *mut u16,
    kernel_mode: i32,
}

#[repr(C)]
struct FwpmSubLayer0 {
    sub_layer_key: GUID,
    display_data: FwpmDisplayData0,
    flags: u32,
    provider_key: *mut GUID,
    provider_data: FwpByteBlob,
    weight: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FwpmFilterCondition0 {
    field_key: GUID,
    match_type: u32,
    condition_value: FwpValue0,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FwpmAction0 {
    action_type: u32,
    filter_type: GUID,
}

#[repr(C)]
struct FwpmFilter0 {
    filter_key: GUID,
    display_data: FwpmDisplayData0,
    flags: u32,
    provider_key: *mut GUID,
    provider_data: FwpByteBlob,
    layer_key: GUID,
    sub_layer_key: GUID,
    weight: FwpValue0,
    num_filter_conditions: u32,
    filter_condition: *const FwpmFilterCondition0,
    action: FwpmAction0,
    _pad_context: u32,
    provider_context_key: GUID,
    reserved: *mut GUID,
    #[cfg(target_pointer_width = "32")]
    _pad_filter_id: u32,
    filter_id: u64,
    effective_weight: FwpValue0,
}

/// Masked IPv4 prefix used for WFP leak rules.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct WfpIpv4Prefix {
    pub addr: Ipv4Addr,
    pub prefix_len: u8,
}

impl WfpIpv4Prefix {
    #[must_use]
    pub fn canonical(self) -> Self {
        let len = self.prefix_len.min(32);
        let mask = prefix_mask(len);
        Self {
            addr: Ipv4Addr::from(u32::from(self.addr) & mask),
            prefix_len: len,
        }
    }

    fn overlaps(self, other: Self) -> bool {
        let a = self.canonical();
        let b = other.canonical();
        let common = a.prefix_len.min(b.prefix_len);
        let mask = prefix_mask(common);
        (u32::from(a.addr) & mask) == (u32::from(b.addr) & mask)
    }

    fn intersection(self, other: Self) -> Option<Self> {
        let a = self.canonical();
        let b = other.canonical();
        if !a.overlaps(b) {
            return None;
        }
        Some(if a.prefix_len >= b.prefix_len { a } else { b })
    }
}

/// Masked IPv6 prefix used for WFP leak rules.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct WfpIpv6Prefix {
    pub addr: Ipv6Addr,
    pub prefix_len: u8,
}

impl WfpIpv6Prefix {
    #[must_use]
    pub fn canonical(self) -> Self {
        let len = self.prefix_len.min(128);
        let mask = ipv6_prefix_mask(len);
        let bits = u128::from_be_bytes(self.addr.octets()) & mask;
        Self {
            addr: Ipv6Addr::from(bits),
            prefix_len: len,
        }
    }

    fn overlaps(self, other: Self) -> bool {
        let a = self.canonical();
        let b = other.canonical();
        let common = a.prefix_len.min(b.prefix_len);
        let mask = ipv6_prefix_mask(common);
        (u128::from_be_bytes(a.addr.octets()) & mask)
            == (u128::from_be_bytes(b.addr.octets()) & mask)
    }

    fn intersection(self, other: Self) -> Option<Self> {
        let a = self.canonical();
        let b = other.canonical();
        if !a.overlaps(b) {
            return None;
        }
        Some(if a.prefix_len >= b.prefix_len { a } else { b })
    }
}

/// Family-tagged WFP IP prefix.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum WfpIpPrefix {
    V4(WfpIpv4Prefix),
    V6(WfpIpv6Prefix),
}

impl WfpIpPrefix {
    #[must_use]
    pub fn canonical(self) -> Self {
        match self {
            Self::V4(v4) => Self::V4(v4.canonical()),
            Self::V6(v6) => Self::V6(v6.canonical()),
        }
    }
}

/// Normalized IPv4/IPv6 leak-protection rule category.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum WfpLeakRuleKind {
    Dns,
    WinDnsClient,
    MisconfigTun,
    All,
    AllExceptLan,
    Icmp,
    Tcp { ports: Option<(u16, u16)> },
    Udp { ports: Option<(u16, u16)> },
    TcpAndUdp { ports: Option<(u16, u16)> },
}

/// One WFP leak-protection rule (either family-agnostic `prefix: None` or scoped to V4/V6).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct WfpLeakRule {
    pub kind: WfpLeakRuleKind,
    pub prefix: Option<WfpIpPrefix>,
}

/// Per-TUN WFP specification combining declared leak rules and route readiness.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WfpTunSpec {
    pub rules: Vec<WfpLeakRule>,
    pub has_ipv4_routes: bool,
    pub has_ipv6_routes: bool,
}

/// Per-TUN narrow in-subnet NAT / loopback reflection permit (`stack: "system"` / `loopbackAddresses`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WfpReflectPermit {
    pub tun_luid: u64,
    pub peer_ips: Vec<Ipv4Addr>,
    pub peer_ips_v6: Vec<Ipv6Addr>,
}

struct SystemDll {
    module: HMODULE,
}

impl SystemDll {
    fn load(name: &str) -> io::Result<Self> {
        if name.is_empty() || name.as_bytes().contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "system DLL name is empty or contains interior NUL",
            ));
        }
        let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        // SAFETY: `wide` is NUL-terminated and lookup is restricted to System32.
        let module =
            unsafe { LoadLibraryExW(wide.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if module.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { module })
    }

    /// Resolves an exported Win32 symbol from this System32 module as function pointer type `T`.
    ///
    /// # Safety
    /// `T` must be an `extern "system"` function pointer matching the exact ABI of the exported
    /// symbol `name`, and the returned pointer must not be invoked after `self` is dropped.
    unsafe fn proc<T: Copy>(&self, name: &str) -> io::Result<T> {
        const {
            assert!(size_of::<T>() == size_of::<unsafe extern "system" fn() -> isize>());
        }
        if name.is_empty() || name.as_bytes().contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "exported symbol name is empty or contains interior NUL",
            ));
        }
        let mut sym = Vec::with_capacity(name.len() + 1);
        sym.extend_from_slice(name.as_bytes());
        sym.push(0);
        // SAFETY: `self.module` is live and `sym` is NUL-terminated ASCII with no interior NULs.
        let addr = unsafe { GetProcAddress(self.module, sym.as_ptr()) }
            .ok_or_else(io::Error::last_os_error)?;
        // SAFETY: `size_of::<T>() == size_of::<unsafe extern "system" fn() -> isize>()` is asserted
        // at compile time and the caller guarantees `T` matches the exact Win32 ABI of `name`.
        Ok(unsafe { std::mem::transmute_copy(&addr) })
    }
}

impl Drop for SystemDll {
    fn drop(&mut self) {
        // SAFETY: `self.module` is an owned non-null handle obtained from `LoadLibraryExW`.
        unsafe {
            FreeLibrary(self.module);
        }
    }
}

struct WfpApi {
    _fwpuclnt: SystemDll,
    _advapi32: SystemDll,
    _kernel32: SystemDll,
    engine_open: FwpmEngineOpen0Fn,
    engine_close: FwpmEngineClose0Fn,
    txn_begin: FwpmTransactionBegin0Fn,
    txn_commit: FwpmTransactionCommit0Fn,
    txn_abort: FwpmTransactionAbort0Fn,
    sublayer_add: FwpmSubLayerAdd0Fn,
    sublayer_get_by_key: FwpmSubLayerGetByKey0Fn,
    filter_add: FwpmFilterAdd0Fn,
    get_app_id: FwpmGetAppIdFromFileName0Fn,
    free_memory: FwpmFreeMemory0Fn,
    convert_sddl: ConvertStringSecurityDescriptorToSecurityDescriptorWFn,
    local_free: LocalFreeFn,
}

impl WfpApi {
    fn load() -> io::Result<Self> {
        let fwpuclnt = SystemDll::load("fwpuclnt.dll")?;
        let advapi32 = SystemDll::load("advapi32.dll")?;
        let kernel32 = SystemDll::load("kernel32.dll")?;
        // SAFETY: exact documented Win32 System32 signatures on x86/x64 Windows.
        unsafe {
            Ok(Self {
                engine_open: fwpuclnt.proc("FwpmEngineOpen0")?,
                engine_close: fwpuclnt.proc("FwpmEngineClose0")?,
                txn_begin: fwpuclnt.proc("FwpmTransactionBegin0")?,
                txn_commit: fwpuclnt.proc("FwpmTransactionCommit0")?,
                txn_abort: fwpuclnt.proc("FwpmTransactionAbort0")?,
                sublayer_add: fwpuclnt.proc("FwpmSubLayerAdd0")?,
                sublayer_get_by_key: fwpuclnt.proc("FwpmSubLayerGetByKey0")?,
                filter_add: fwpuclnt.proc("FwpmFilterAdd0")?,
                get_app_id: fwpuclnt.proc("FwpmGetAppIdFromFileName0")?,
                free_memory: fwpuclnt.proc("FwpmFreeMemory0")?,
                convert_sddl: advapi32
                    .proc("ConvertStringSecurityDescriptorToSecurityDescriptorW")?,
                local_free: kernel32.proc("LocalFree")?,
                _fwpuclnt: fwpuclnt,
                _advapi32: advapi32,
                _kernel32: kernel32,
            })
        }
    }
}

/// Owned dynamic Windows Filtering Platform (BFE) session.
///
/// Closing this handle or terminating the process automatically deletes the
/// dedicated sublayer and all leak-protection filters atomically in BFE.
pub struct WfpSession {
    api: WfpApi,
    engine: *mut c_void,
    sublayer_guid: AdapterGuid,
    filter_count: usize,
}

// SAFETY: `WfpSession` uniquely owns the BFE engine handle; BFE engine handles
// are safe to close from another owner thread on shutdown.
unsafe impl Send for WfpSession {}

impl WfpSession {
    /// Returns the sublayer GUID registered in Windows BFE.
    #[must_use]
    pub const fn sublayer_guid(&self) -> AdapterGuid {
        self.sublayer_guid
    }

    /// Returns the number of committed IPv4 WFP filters in this session.
    #[must_use]
    pub const fn filter_count(&self) -> usize {
        self.filter_count
    }

    /// Opens a dynamic WFP session, installs highest-weight IPv4 filters in a
    /// single atomic transaction, commits them, and flushes DNS cache when needed.
    ///
    /// # Errors
    /// Fails closed if `fwpuclnt.dll`, `FwpmGetAppIdFromFileName0`, or any WFP
    /// call fails, aborting the BFE transaction before returning.
    pub fn open(
        exe_path: &Path,
        sublayer_guid: AdapterGuid,
        specs: &[WfpTunSpec],
        all_tun_luids: &[u64],
    ) -> io::Result<Self> {
        Self::open_with_reflect(exe_path, sublayer_guid, specs, all_tun_luids, &[])
    }

    /// Opens a dynamic WFP session combining optional leak-protection rules with
    /// narrow per-TUN in-subnet NAT / loopback reflection permits.
    ///
    /// # Errors
    /// Fails closed if `fwpuclnt.dll`, `FwpmGetAppIdFromFileName0`, zero TUN LUIDs,
    /// empty filter specification, or any WFP call fails.
    #[allow(
        clippy::too_many_lines,
        reason = "atomic WFP transaction owns BFE handle, app ID, SD, and pinned condition lifetime"
    )]
    pub fn open_with_reflect(
        exe_path: &Path,
        sublayer_guid: AdapterGuid,
        specs: &[WfpTunSpec],
        all_tun_luids: &[u64],
        reflect_permits: &[WfpReflectPermit],
    ) -> io::Result<Self> {
        let expanded = expand_specs(specs);
        let has_reflect = reflect_permits
            .iter()
            .any(|p| !p.peer_ips.is_empty() || !p.peer_ips_v6.is_empty());
        let has_ipv6_routes = specs.iter().any(|spec| spec.has_ipv6_routes);
        if expanded.is_empty() && !has_reflect {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "at least one WFP leak or reflection rule is required",
            ));
        }
        if all_tun_luids.is_empty()
            || all_tun_luids.contains(&0)
            || reflect_permits.iter().any(|p| p.tun_luid == 0)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "valid non-zero TUN LUIDs are required for WFP leak protection",
            ));
        }

        let api = WfpApi::load()?;
        let session_name = wide_nul("Weneed Core TUN");
        let session_desc = FwpmSession0 {
            session_key: GUID::from_u128(0),
            display_data: FwpmDisplayData0 {
                name: session_name.as_ptr(),
                description: null(),
            },
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            txn_wait_timeout_in_msec: 0,
            process_id: 0,
            sid: null_mut(),
            username: null_mut(),
            kernel_mode: 0,
        };
        let mut engine: *mut c_void = null_mut();
        // SAFETY: `session_desc` and its UTF-16 `session_name` remain live through `FwpmEngineOpen0`,
        // and `engine` is a valid out-pointer.
        let status = unsafe {
            (api.engine_open)(
                null(),
                RPC_C_AUTHN_WINNT,
                null(),
                &raw const session_desc,
                &raw mut engine,
            )
        };
        check_fwp("FwpmEngineOpen0", status)?;
        if engine.is_null() {
            return Err(io::Error::other("FwpmEngineOpen0 returned null engine"));
        }

        let mut tx = TxGuard {
            abort: &api.txn_abort,
            close: &api.engine_close,
            engine,
            in_txn: false,
            committed: false,
        };

        // SAFETY: `engine` is a live BFE engine handle owned by `tx`.
        let begin_status = unsafe { (api.txn_begin)(engine, 0) };
        check_fwp("FwpmTransactionBegin0", begin_status)?;
        tx.in_txn = true;

        let exe_units: Vec<u16> = exe_path.as_os_str().encode_wide().collect();
        if exe_units.is_empty() || exe_units.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "WFP executable path is empty or contains interior NUL",
            ));
        }
        let exe_wide: Vec<u16> = exe_units.into_iter().chain(Some(0)).collect();
        let mut app_id: *mut FwpByteBlob = null_mut();
        // SAFETY: `exe_wide` is NUL-terminated UTF-16 and `app_id` is a valid out-pointer.
        let app_status = unsafe { (api.get_app_id)(exe_wide.as_ptr(), &raw mut app_id) };
        check_fwp("FwpmGetAppIdFromFileName0", app_status)?;
        if app_id.is_null() {
            return Err(io::Error::other(
                "FwpmGetAppIdFromFileName0 returned null AppID blob",
            ));
        }
        let app_id_guard = FwpMemGuard {
            free: api.free_memory,
            ptr: app_id.cast(),
            _api: PhantomData::<&WfpApi>,
        };

        let sublayer_key = native_guid(sublayer_guid);
        let sublayer = FwpmSubLayer0 {
            sub_layer_key: sublayer_key,
            display_data: FwpmDisplayData0 {
                name: session_name.as_ptr(),
                description: null(),
            },
            flags: 0,
            provider_key: null_mut(),
            provider_data: FwpByteBlob {
                size: 0,
                data: null_mut(),
            },
            weight: u16::MAX,
        };
        // SAFETY: `engine` has an active write transaction and `sublayer` is fully initialized.
        let sub_status = unsafe { (api.sublayer_add)(engine, &raw const sublayer, null_mut()) };
        check_fwp("FwpmSubLayerAdd0", sub_status)?;

        let mut arena = WfpArena::default();
        let luids: Vec<Box<u64>> = all_tun_luids.iter().copied().map(Box::new).collect();
        let mut sd_guard: Option<LocalFreeGuard<'_>> = None;

        let self_cond = cond(
            FWPM_CONDITION_ALE_APP_ID,
            FWP_BYTE_BLOB_TYPE,
            app_id.addr(),
        );
        let loopback_cond = FwpmFilterCondition0 {
            field_key: FWPM_CONDITION_FLAGS,
            match_type: FWP_MATCH_FLAGS_ALL_SET,
            condition_value: FwpValue0 {
                typ: FWP_UINT32,
                value: usize::try_from(FWP_CONDITION_FLAG_IS_LOOPBACK).unwrap_or(1),
            },
        };
        let dhcp_conds = [
            cond(
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_UINT8,
                usize::from(IPPROTO_UDP),
            ),
            cond(FWPM_CONDITION_IP_LOCAL_PORT, FWP_UINT16, 68),
            cond(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, 67),
        ];

        let mut filter_count = 0usize;
        let blocks_dns = !expanded.is_empty() && expanded_blocks_dns(&expanded);
        let mut writer = FilterWriter {
            api: &api,
            engine,
            sublayer_key: &sublayer_key,
            counter: &mut filter_count,
        };

        if !expanded.is_empty() {
            for (layer_key, self_flags, via_field) in [
                (
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
                    FWPM_CONDITION_IP_NEXTHOP_INTERFACE,
                ),
                (
                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                    0u32,
                    FWPM_CONDITION_IP_ARRIVAL_INTERFACE,
                ),
            ] {
                writer.add(
                    &layer_key,
                    "Weneed TUN: permit core",
                    self_flags,
                    FWP_ACTION_PERMIT,
                    WEIGHT_CORE,
                    &[self_cond],
                )?;

                writer.add(
                    &layer_key,
                    "Weneed TUN: permit loopback",
                    0,
                    FWP_ACTION_PERMIT,
                    WEIGHT_PERMIT,
                    &[loopback_cond],
                )?;

                writer.add(
                    &layer_key,
                    "Weneed TUN: permit DHCPv4",
                    0,
                    FWP_ACTION_PERMIT,
                    WEIGHT_PERMIT,
                    &dhcp_conds,
                )?;

                for luid_box in &luids {
                    let luid_ptr = (&raw const **luid_box).addr();
                    let tun_conds = [
                        cond(FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_UINT64, luid_ptr),
                        cond(via_field, FWP_UINT64, luid_ptr),
                    ];
                    writer.add(
                        &layer_key,
                        "Weneed TUN: permit through TUN",
                        0,
                        FWP_ACTION_PERMIT,
                        WEIGHT_PERMIT,
                        &tun_conds,
                    )?;
                }

                for rule in &expanded {
                    if matches!(rule.prefix, Some(WfpIpPrefix::V6(_))) {
                        continue;
                    }
                    let mut conds = Vec::new();
                    let Some(filter_name) =
                        push_rule_block_conds(rule.kind, false, &mut conds, &mut arena)
                    else {
                        continue;
                    };
                    if let Some(WfpIpPrefix::V4(prefix)) = rule.prefix {
                        push_remote_prefixes(&mut conds, &mut arena, &[prefix]);
                    }
                    writer.add(
                        &layer_key,
                        filter_name,
                        0,
                        FWP_ACTION_BLOCK,
                        WEIGHT_BLOCK,
                        &conds,
                    )?;
                }

                let all_except_lan_prefixes =
                    collect_v4_prefixes(&expanded, WfpLeakRuleKind::AllExceptLan);
                if !all_except_lan_prefixes.is_empty() {
                    let lan_parts = lan_within(&all_except_lan_prefixes);
                    if !lan_parts.is_empty() {
                        let mut conds = Vec::new();
                        push_remote_prefixes(&mut conds, &mut arena, &lan_parts);
                        writer.add(
                            &layer_key,
                            "Weneed TUN: permit LAN",
                            0,
                            FWP_ACTION_PERMIT,
                            WEIGHT_LAN,
                            &conds,
                        )?;
                    }
                    let mut block_conds = Vec::new();
                    push_remote_prefixes(&mut block_conds, &mut arena, &all_except_lan_prefixes);
                    writer.add(
                        &layer_key,
                        "Weneed TUN: block allExceptLan",
                        0,
                        FWP_ACTION_BLOCK,
                        WEIGHT_ALL_EXCEPT_LAN,
                        &block_conds,
                    )?;
                }
            }

            let dhcp6_all_servers = [WfpIpv6Prefix {
                addr: Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2),
                prefix_len: 128,
            }];
            let mut dhcp6_connect_conds = vec![
                cond(
                    FWPM_CONDITION_IP_PROTOCOL,
                    FWP_UINT8,
                    usize::from(IPPROTO_UDP),
                ),
                cond(FWPM_CONDITION_IP_LOCAL_PORT, FWP_UINT16, 546),
                cond(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, 547),
            ];
            push_remote_v6_prefixes(&mut dhcp6_connect_conds, &mut arena, &dhcp6_all_servers);
            let dhcp6_recv_conds = [
                cond(
                    FWPM_CONDITION_IP_PROTOCOL,
                    FWP_UINT8,
                    usize::from(IPPROTO_UDP),
                ),
                cond(FWPM_CONDITION_IP_LOCAL_PORT, FWP_UINT16, 546),
                cond(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, 547),
            ];
            let mut ndp_mld_conds = Vec::with_capacity(2 + NDP_ICMPV6_TYPES.len());
            ndp_mld_conds.push(cond(
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_UINT8,
                usize::from(IPPROTO_ICMPV6),
            ));
            for icmp_type in NDP_ICMPV6_TYPES {
                ndp_mld_conds.push(cond(
                    FWPM_CONDITION_IP_LOCAL_PORT,
                    FWP_UINT16,
                    usize::from(icmp_type),
                ));
            }
            ndp_mld_conds.push(cond(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, 0));

            for (layer_key, self_flags, via_field, is_connect) in [
                (
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
                    FWPM_CONDITION_IP_NEXTHOP_INTERFACE,
                    true,
                ),
                (
                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                    0u32,
                    FWPM_CONDITION_IP_ARRIVAL_INTERFACE,
                    false,
                ),
            ] {
                writer.add(
                    &layer_key,
                    "Weneed TUN: permit core (v6)",
                    self_flags,
                    FWP_ACTION_PERMIT,
                    WEIGHT_CORE,
                    &[self_cond],
                )?;
                writer.add(
                    &layer_key,
                    "Weneed TUN: permit loopback (v6)",
                    0,
                    FWP_ACTION_PERMIT,
                    WEIGHT_PERMIT,
                    &[loopback_cond],
                )?;
                writer.add(
                    &layer_key,
                    "Weneed TUN: permit DHCPv6",
                    0,
                    FWP_ACTION_PERMIT,
                    WEIGHT_PERMIT,
                    if is_connect {
                        &dhcp6_connect_conds
                    } else {
                        &dhcp6_recv_conds
                    },
                )?;
                writer.add(
                    &layer_key,
                    "Weneed TUN: permit ICMPv6 NDP/MLD",
                    0,
                    FWP_ACTION_PERMIT,
                    WEIGHT_PERMIT,
                    &ndp_mld_conds,
                )?;
                for luid_box in &luids {
                    let luid_ptr = (&raw const **luid_box).addr();
                    let tun_conds = [
                        cond(FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_UINT64, luid_ptr),
                        cond(via_field, FWP_UINT64, luid_ptr),
                    ];
                    writer.add(
                        &layer_key,
                        "Weneed TUN: permit through TUN (v6)",
                        0,
                        FWP_ACTION_PERMIT,
                        WEIGHT_PERMIT,
                        &tun_conds,
                    )?;
                }

                if !has_ipv6_routes {
                    if is_connect {
                        writer.add(
                            &layer_key,
                            "Weneed TUN: block unrouted IPv6",
                            0,
                            FWP_ACTION_BLOCK,
                            WEIGHT_BLOCK,
                            &[],
                        )?;
                    }
                    continue;
                }

                for rule in &expanded {
                    if matches!(rule.prefix, Some(WfpIpPrefix::V4(_))) {
                        continue;
                    }
                    let mut conds = Vec::new();
                    let Some(filter_name) =
                        push_rule_block_conds(rule.kind, true, &mut conds, &mut arena)
                    else {
                        continue;
                    };
                    if let Some(WfpIpPrefix::V6(prefix)) = rule.prefix {
                        push_remote_v6_prefixes(&mut conds, &mut arena, &[prefix]);
                    }
                    writer.add(
                        &layer_key,
                        filter_name,
                        0,
                        FWP_ACTION_BLOCK,
                        WEIGHT_BLOCK,
                        &conds,
                    )?;
                }

                let all_except_v6 = collect_v6_prefixes(&expanded, WfpLeakRuleKind::AllExceptLan);
                if !all_except_v6.is_empty() {
                    let lan_v6_parts = lan_v6_within(&all_except_v6);
                    if !lan_v6_parts.is_empty() {
                        let mut conds = Vec::new();
                        push_remote_v6_prefixes(&mut conds, &mut arena, &lan_v6_parts);
                        writer.add(
                            &layer_key,
                            "Weneed TUN: permit LAN (v6)",
                            0,
                            FWP_ACTION_PERMIT,
                            WEIGHT_LAN,
                            &conds,
                        )?;
                    }
                    let mut block_conds = Vec::new();
                    push_remote_v6_prefixes(&mut block_conds, &mut arena, &all_except_v6);
                    writer.add(
                        &layer_key,
                        "Weneed TUN: block allExceptLan (v6)",
                        0,
                        FWP_ACTION_BLOCK,
                        WEIGHT_ALL_EXCEPT_LAN,
                        &block_conds,
                    )?;
                }
            }

            let dns_client_v4_prefixes =
                collect_v4_prefixes(&expanded, WfpLeakRuleKind::WinDnsClient);
            let dns_client_v6_prefixes = if has_ipv6_routes {
                collect_v6_prefixes(&expanded, WfpLeakRuleKind::WinDnsClient)
            } else {
                Vec::new()
            };
            if !dns_client_v4_prefixes.is_empty() || !dns_client_v6_prefixes.is_empty() {
                let sddl = wide_nul(DNS_CLIENT_SDDL);
                let mut sd: *mut c_void = null_mut();
                let mut sd_len = 0u32;
                // SAFETY: `sddl` is a NUL-terminated UTF-16 SDDL string and `sd`/`sd_len` are valid out-pointers.
                let ok = unsafe {
                    (api.convert_sddl)(sddl.as_ptr(), SDDL_REVISION_1, &raw mut sd, &raw mut sd_len)
                };
                if !sd.is_null() {
                    // Bind `LocalFree` ownership immediately so even an error return on `sd_len == 0`
                    // never leaks the allocated security descriptor.
                    sd_guard = Some(LocalFreeGuard {
                        local_free: api.local_free,
                        ptr: sd,
                        _api: PhantomData::<&WfpApi>,
                    });
                }
                if ok == 0 || sd.is_null() || sd_len == 0 {
                    return Err(io::Error::last_os_error());
                }
                let sd_blob = Box::new(FwpByteBlob {
                    size: sd_len,
                    data: sd.cast(),
                });
                let sd_blob_ptr = (&raw const *sd_blob).addr();
                arena.blobs.push(sd_blob);

                let dns_client_cond = cond(
                    FWPM_CONDITION_ALE_USER_ID,
                    FWP_SECURITY_DESCRIPTOR_TYPE,
                    sd_blob_ptr,
                );
                if !dns_client_v4_prefixes.is_empty() {
                    let mut mdns_llmnr_conds = vec![
                        dns_client_cond,
                        cond(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, 5353),
                        cond(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, 5355),
                    ];
                    push_remote_prefixes(&mut mdns_llmnr_conds, &mut arena, &LAN_IPV4_PREFIXES);
                    writer.add(
                        &FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                        "Weneed TUN: permit DNS client local-link",
                        0,
                        FWP_ACTION_PERMIT,
                        WEIGHT_LOCAL_LINK,
                        &mdns_llmnr_conds,
                    )?;

                    let mut block_dns_client = vec![dns_client_cond];
                    push_remote_prefixes(
                        &mut block_dns_client,
                        &mut arena,
                        &dns_client_v4_prefixes,
                    );
                    writer.add(
                        &FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                        "Weneed TUN: block DNS client",
                        0,
                        FWP_ACTION_BLOCK,
                        WEIGHT_DNS_CLIENT,
                        &block_dns_client,
                    )?;
                }
                if !dns_client_v6_prefixes.is_empty() {
                    let mut mdns_llmnr_v6_conds = vec![
                        dns_client_cond,
                        cond(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, 5353),
                        cond(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, 5355),
                    ];
                    push_remote_v6_prefixes(
                        &mut mdns_llmnr_v6_conds,
                        &mut arena,
                        &LAN_IPV6_PREFIXES,
                    );
                    writer.add(
                        &FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                        "Weneed TUN: permit DNS client local-link (v6)",
                        0,
                        FWP_ACTION_PERMIT,
                        WEIGHT_LOCAL_LINK,
                        &mdns_llmnr_v6_conds,
                    )?;

                    let mut block_dns_client_v6 = vec![dns_client_cond];
                    push_remote_v6_prefixes(
                        &mut block_dns_client_v6,
                        &mut arena,
                        &dns_client_v6_prefixes,
                    );
                    writer.add(
                        &FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                        "Weneed TUN: block DNS client (v6)",
                        0,
                        FWP_ACTION_BLOCK,
                        WEIGHT_DNS_CLIENT,
                        &block_dns_client_v6,
                    )?;
                }
            }
        }

        let reflect_luids: Vec<Box<u64>> = reflect_permits
            .iter()
            .map(|p| Box::new(p.tun_luid))
            .collect();
        for (permit, luid_box) in reflect_permits.iter().zip(&reflect_luids) {
            let luid_ptr = (&raw const **luid_box).addr();
            if !permit.peer_ips.is_empty() {
                let prefixes: Vec<WfpIpv4Prefix> = permit
                    .peer_ips
                    .iter()
                    .map(|&addr| WfpIpv4Prefix {
                        addr,
                        prefix_len: 32,
                    })
                    .collect();
                for (layer_key, via_field) in [
                    (
                        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                        FWPM_CONDITION_IP_ARRIVAL_INTERFACE,
                    ),
                    (
                        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                        FWPM_CONDITION_IP_NEXTHOP_INTERFACE,
                    ),
                ] {
                    let mut conds = vec![
                        cond(FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_UINT64, luid_ptr),
                        cond(via_field, FWP_UINT64, luid_ptr),
                    ];
                    push_remote_prefixes(&mut conds, &mut arena, &prefixes);
                    writer.add(
                        &layer_key,
                        "Weneed TUN: permit reflect peer",
                        FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
                        FWP_ACTION_PERMIT,
                        WEIGHT_CORE,
                        &conds,
                    )?;
                }
            }
            if !permit.peer_ips_v6.is_empty() {
                let prefixes_v6: Vec<WfpIpv6Prefix> = permit
                    .peer_ips_v6
                    .iter()
                    .map(|&addr| WfpIpv6Prefix {
                        addr,
                        prefix_len: 128,
                    })
                    .collect();
                for (layer_key, via_field) in [
                    (
                        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                        FWPM_CONDITION_IP_ARRIVAL_INTERFACE,
                    ),
                    (
                        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                        FWPM_CONDITION_IP_NEXTHOP_INTERFACE,
                    ),
                ] {
                    let mut conds = vec![
                        cond(FWPM_CONDITION_IP_LOCAL_INTERFACE, FWP_UINT64, luid_ptr),
                        cond(via_field, FWP_UINT64, luid_ptr),
                    ];
                    push_remote_v6_prefixes(&mut conds, &mut arena, &prefixes_v6);
                    writer.add(
                        &layer_key,
                        "Weneed TUN: permit reflect peer (v6)",
                        FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
                        FWP_ACTION_PERMIT,
                        WEIGHT_CORE,
                        &conds,
                    )?;
                }
            }
        }

        // SAFETY: `engine` holds an active transaction whose filters and condition blobs are live.
        let commit_status = unsafe { (api.txn_commit)(engine) };
        check_fwp("FwpmTransactionCommit0", commit_status)?;
        tx.committed = true;
        drop(tx);

        // Drop `arena` (which holds `FwpByteBlob` pointing into `sd_guard`) before freeing `sd_guard`.
        drop(arena);
        drop(sd_guard);
        drop(app_id_guard);

        if blocks_dns {
            let _ = flush_dns_resolver_cache();
        }

        Ok(Self {
            api,
            engine,
            sublayer_guid,
            filter_count,
        })
    }

    /// Explicitly closes the dynamic WFP session (also happens automatically on Drop).
    pub fn close(self) {
        drop(self);
    }
}

impl Drop for WfpSession {
    fn drop(&mut self) {
        if !self.engine.is_null() {
            // SAFETY: `self.engine` is uniquely owned and closed once while `self.api` is still live.
            unsafe {
                (self.api.engine_close)(self.engine);
            }
            self.engine = null_mut();
        }
    }
}

/// Checks via a read-only non-dynamic BFE query whether `sublayer_guid` currently exists.
///
/// # Errors
/// Returns Win32 DLL loading or BFE engine query errors other than `FWP_E_SUBLAYER_NOT_FOUND`.
pub fn wfp_sublayer_exists(sublayer_guid: AdapterGuid) -> io::Result<bool> {
    struct EngineClose<'a> {
        close: FwpmEngineClose0Fn,
        engine: *mut c_void,
        _marker: PhantomData<&'a WfpApi>,
    }
    impl Drop for EngineClose<'_> {
        fn drop(&mut self) {
            // SAFETY: `self.engine` is uniquely owned and closed once while `WfpApi` is live.
            unsafe {
                (self.close)(self.engine);
            }
        }
    }
    let api = WfpApi::load()?;
    let mut engine: *mut c_void = null_mut();
    // SAFETY: Non-dynamic read-only `FwpmEngineOpen0` with valid out-pointer `engine`.
    let open_status = unsafe {
        (api.engine_open)(
            null(),
            RPC_C_AUTHN_WINNT,
            null(),
            null(),
            &raw mut engine,
        )
    };
    check_fwp("FwpmEngineOpen0", open_status)?;
    if engine.is_null() {
        return Err(io::Error::other("FwpmEngineOpen0 returned null engine"));
    }
    let _close = EngineClose {
        close: api.engine_close,
        engine,
        _marker: PhantomData,
    };

    let key = native_guid(sublayer_guid);
    let mut sublayer: *mut FwpmSubLayer0 = null_mut();
    // SAFETY: `engine` is live and `key`/`sublayer` are valid pointers.
    let status = unsafe { (api.sublayer_get_by_key)(engine, &raw const key, &raw mut sublayer) };
    if status == NO_ERROR {
        if !sublayer.is_null() {
            let mut ptr: *mut c_void = sublayer.cast();
            // SAFETY: `sublayer` was allocated by BFE and must be released via `FwpmFreeMemory0`.
            unsafe {
                (api.free_memory)(&raw mut ptr);
            }
        }
        return Ok(true);
    }
    if status == FWP_E_SUBLAYER_NOT_FOUND || status == ERROR_NOT_FOUND {
        return Ok(false);
    }
    check_fwp("FwpmSubLayerGetByKey0", status)?;
    Ok(false)
}

/// Flushes Windows DNS Client resolver cache (`DnsFlushResolverCache`).
///
/// # Errors
/// Returns Win32 DLL load/lookup or DNS cache flush errors.
pub fn flush_dns_resolver_cache() -> io::Result<()> {
    let dll = SystemDll::load("dnsapi.dll")?;
    // SAFETY: `DnsFlushResolverCache` in `dnsapi.dll` has signature `extern "system" fn() -> i32`.
    let flush: DnsFlushResolverCacheFn = unsafe { dll.proc("DnsFlushResolverCache") }?;
    // SAFETY: `dll` remains live across this synchronous call with no pointer arguments.
    let ok = unsafe { flush() };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Expands high-level `wfpBlockLeak` rules (including `"dns"` and `"allExceptLan"`
/// implicit DNS protection and `"misconfigTun"` activation when IPv4 is unrouted).
#[must_use]
pub fn expand_specs(specs: &[WfpTunSpec]) -> Vec<WfpLeakRule> {
    let mut expanded = Vec::new();
    let mut push_unique = |rule: WfpLeakRule| {
        if !expanded.contains(&rule) {
            expanded.push(rule);
        }
    };
    for spec in specs {
        for &rule in &spec.rules {
            let prefix = rule.prefix.map(WfpIpPrefix::canonical);
            match rule.kind {
                WfpLeakRuleKind::MisconfigTun => {
                    let allow_v4 =
                        !spec.has_ipv4_routes && !matches!(prefix, Some(WfpIpPrefix::V6(_)));
                    let allow_v6 =
                        !spec.has_ipv6_routes && !matches!(prefix, Some(WfpIpPrefix::V4(_)));
                    match (prefix, allow_v4, allow_v6) {
                        (None, true, true)
                        | (Some(_), true, false)
                        | (Some(_), false, true) => {
                            push_unique(WfpLeakRule {
                                kind: WfpLeakRuleKind::MisconfigTun,
                                prefix,
                            });
                        }
                        (None, true, false) => {
                            push_unique(WfpLeakRule {
                                kind: WfpLeakRuleKind::MisconfigTun,
                                prefix: Some(WfpIpPrefix::V4(WfpIpv4Prefix {
                                    addr: Ipv4Addr::UNSPECIFIED,
                                    prefix_len: 0,
                                })),
                            });
                        }
                        (None, false, true) => {
                            push_unique(WfpLeakRule {
                                kind: WfpLeakRuleKind::MisconfigTun,
                                prefix: Some(WfpIpPrefix::V6(WfpIpv6Prefix {
                                    addr: Ipv6Addr::UNSPECIFIED,
                                    prefix_len: 0,
                                })),
                            });
                        }
                        _ => {}
                    }
                }
                WfpLeakRuleKind::Dns => {
                    push_unique(WfpLeakRule {
                        kind: WfpLeakRuleKind::TcpAndUdp {
                            ports: Some((53, 53)),
                        },
                        prefix,
                    });
                    push_unique(WfpLeakRule {
                        kind: WfpLeakRuleKind::TcpAndUdp {
                            ports: Some((853, 853)),
                        },
                        prefix,
                    });
                    push_unique(WfpLeakRule {
                        kind: WfpLeakRuleKind::WinDnsClient,
                        prefix,
                    });
                }
                WfpLeakRuleKind::AllExceptLan => {
                    push_unique(WfpLeakRule {
                        kind: WfpLeakRuleKind::AllExceptLan,
                        prefix,
                    });
                    push_unique(WfpLeakRule {
                        kind: WfpLeakRuleKind::TcpAndUdp {
                            ports: Some((53, 53)),
                        },
                        prefix,
                    });
                    push_unique(WfpLeakRule {
                        kind: WfpLeakRuleKind::TcpAndUdp {
                            ports: Some((853, 853)),
                        },
                        prefix,
                    });
                    push_unique(WfpLeakRule {
                        kind: WfpLeakRuleKind::WinDnsClient,
                        prefix,
                    });
                }
                kind => {
                    push_unique(WfpLeakRule { kind, prefix });
                }
            }
        }
    }
    expanded
}

fn expanded_blocks_dns(rules: &[WfpLeakRule]) -> bool {
    rules.iter().any(|r| {
        let hits_53 = |ports: Option<(u16, u16)>| ports.is_none_or(|(lo, hi)| lo <= 53 && 53 <= hi);
        match r.kind {
            WfpLeakRuleKind::All
            | WfpLeakRuleKind::MisconfigTun
            | WfpLeakRuleKind::Dns
            | WfpLeakRuleKind::WinDnsClient => true,
            WfpLeakRuleKind::Tcp { ports }
            | WfpLeakRuleKind::Udp { ports }
            | WfpLeakRuleKind::TcpAndUdp { ports } => hits_53(ports),
            WfpLeakRuleKind::AllExceptLan | WfpLeakRuleKind::Icmp => false,
        }
    })
}

fn collect_v4_prefixes(rules: &[WfpLeakRule], wanted: WfpLeakRuleKind) -> Vec<WfpIpv4Prefix> {
    let mut out = Vec::new();
    for rule in rules {
        if rule.kind != wanted {
            continue;
        }
        let canon = match rule.prefix {
            None => WfpIpv4Prefix {
                addr: Ipv4Addr::UNSPECIFIED,
                prefix_len: 0,
            },
            Some(WfpIpPrefix::V4(v4)) => v4.canonical(),
            Some(WfpIpPrefix::V6(_)) => continue,
        };
        if !out.contains(&canon) {
            out.push(canon);
        }
    }
    out
}

fn collect_v6_prefixes(rules: &[WfpLeakRule], wanted: WfpLeakRuleKind) -> Vec<WfpIpv6Prefix> {
    let mut out = Vec::new();
    for rule in rules {
        if rule.kind != wanted {
            continue;
        }
        let canon = match rule.prefix {
            None => WfpIpv6Prefix {
                addr: Ipv6Addr::UNSPECIFIED,
                prefix_len: 0,
            },
            Some(WfpIpPrefix::V6(v6)) => v6.canonical(),
            Some(WfpIpPrefix::V4(_)) => continue,
        };
        if !out.contains(&canon) {
            out.push(canon);
        }
    }
    out
}

fn lan_within(prefixes: &[WfpIpv4Prefix]) -> Vec<WfpIpv4Prefix> {
    let mut parts = Vec::new();
    for lan in LAN_IPV4_PREFIXES {
        for &prefix in prefixes {
            if let Some(inter) = lan.intersection(prefix)
                && !parts.contains(&inter)
            {
                parts.push(inter);
            }
        }
    }
    parts
}

fn lan_v6_within(prefixes: &[WfpIpv6Prefix]) -> Vec<WfpIpv6Prefix> {
    let mut parts = Vec::new();
    for lan in LAN_IPV6_PREFIXES {
        for &prefix in prefixes {
            if let Some(inter) = lan.intersection(prefix)
                && !parts.contains(&inter)
            {
                parts.push(inter);
            }
        }
    }
    parts
}

#[derive(Default)]
#[allow(
    clippy::vec_box,
    reason = "boxing keeps condition-referenced WFP structs at stable heap addresses across Vec growth"
)]
struct WfpArena {
    addrs: Vec<Box<FwpV4AddrAndMask>>,
    addrs_v6: Vec<Box<FwpV6AddrAndMask>>,
    ranges: Vec<Box<FwpRange0>>,
    blobs: Vec<Box<FwpByteBlob>>,
}

fn push_rule_block_conds(
    kind: WfpLeakRuleKind,
    is_v6: bool,
    conds: &mut Vec<FwpmFilterCondition0>,
    arena: &mut WfpArena,
) -> Option<&'static str> {
    match kind {
        WfpLeakRuleKind::Tcp { ports } => {
            conds.push(cond(
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_UINT8,
                usize::from(IPPROTO_TCP),
            ));
            push_ports(conds, arena, ports);
            Some(if is_v6 {
                "Weneed TUN: block TCP (v6)"
            } else {
                "Weneed TUN: block TCP"
            })
        }
        WfpLeakRuleKind::Udp { ports } => {
            conds.push(cond(
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_UINT8,
                usize::from(IPPROTO_UDP),
            ));
            push_ports(conds, arena, ports);
            Some(if is_v6 {
                "Weneed TUN: block UDP (v6)"
            } else {
                "Weneed TUN: block UDP"
            })
        }
        WfpLeakRuleKind::TcpAndUdp { ports } => {
            conds.push(cond(
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_UINT8,
                usize::from(IPPROTO_TCP),
            ));
            conds.push(cond(
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_UINT8,
                usize::from(IPPROTO_UDP),
            ));
            push_ports(conds, arena, ports);
            Some(if is_v6 {
                "Weneed TUN: block TCP/UDP (v6)"
            } else {
                "Weneed TUN: block TCP/UDP"
            })
        }
        WfpLeakRuleKind::Icmp => {
            conds.push(cond(
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_UINT8,
                usize::from(if is_v6 { IPPROTO_ICMPV6 } else { IPPROTO_ICMP }),
            ));
            Some(if is_v6 {
                "Weneed TUN: block ICMPv6"
            } else {
                "Weneed TUN: block ICMP"
            })
        }
        WfpLeakRuleKind::All => Some(if is_v6 {
            "Weneed TUN: block all (v6)"
        } else {
            "Weneed TUN: block all"
        }),
        WfpLeakRuleKind::MisconfigTun => Some(if is_v6 {
            "Weneed TUN: block misconfigTun (v6)"
        } else {
            "Weneed TUN: block misconfigTun"
        }),
        WfpLeakRuleKind::AllExceptLan
        | WfpLeakRuleKind::WinDnsClient
        | WfpLeakRuleKind::Dns => None,
    }
}

fn push_ports(
    conds: &mut Vec<FwpmFilterCondition0>,
    arena: &mut WfpArena,
    ports: Option<(u16, u16)>,
) {
    let Some((lo, hi)) = ports else {
        return;
    };
    if lo == 0 || lo == 1 && hi == u16::MAX {
        return;
    }
    if lo == hi {
        conds.push(cond(FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, usize::from(lo)));
    } else {
        let range = Box::new(FwpRange0 {
            value_low: FwpValue0 {
                typ: FWP_UINT16,
                value: usize::from(lo),
            },
            value_high: FwpValue0 {
                typ: FWP_UINT16,
                value: usize::from(hi),
            },
        });
        let ptr = (&raw const *range) as usize;
        arena.ranges.push(range);
        conds.push(FwpmFilterCondition0 {
            field_key: FWPM_CONDITION_IP_REMOTE_PORT,
            match_type: FWP_MATCH_RANGE,
            condition_value: FwpValue0 {
                typ: FWP_RANGE_TYPE,
                value: ptr,
            },
        });
    }
}

fn push_remote_prefixes(
    conds: &mut Vec<FwpmFilterCondition0>,
    arena: &mut WfpArena,
    prefixes: &[WfpIpv4Prefix],
) {
    if prefixes.iter().any(|p| p.prefix_len == 0) {
        return;
    }
    for prefix in prefixes {
        let canon = prefix.canonical();
        let boxed = Box::new(FwpV4AddrAndMask {
            addr: u32::from(canon.addr),
            mask: prefix_mask(canon.prefix_len),
        });
        let ptr = (&raw const *boxed) as usize;
        arena.addrs.push(boxed);
        conds.push(cond(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_V4_ADDR_MASK, ptr));
    }
}

fn push_remote_v6_prefixes(
    conds: &mut Vec<FwpmFilterCondition0>,
    arena: &mut WfpArena,
    prefixes: &[WfpIpv6Prefix],
) {
    if prefixes.iter().any(|p| p.prefix_len == 0) {
        return;
    }
    for prefix in prefixes {
        let canon = prefix.canonical();
        let boxed = Box::new(FwpV6AddrAndMask {
            addr: canon.addr.octets(),
            prefix_len: canon.prefix_len,
        });
        let ptr = (&raw const *boxed) as usize;
        arena.addrs_v6.push(boxed);
        conds.push(cond(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_V6_ADDR_MASK, ptr));
    }
}

struct FilterWriter<'a> {
    api: &'a WfpApi,
    engine: *mut c_void,
    sublayer_key: &'a GUID,
    counter: &'a mut usize,
}

impl FilterWriter<'_> {
    fn add(
        &mut self,
        layer_key: &GUID,
        name: &str,
        flags: u32,
        action_type: u32,
        weight: u8,
        conditions: &[FwpmFilterCondition0],
    ) -> io::Result<()> {
        condition_sets::visit(conditions, |set| {
            self.add_single(layer_key, name, flags, action_type, weight, set)
        })
    }

    fn add_single(
        &mut self,
        layer_key: &GUID,
        name: &str,
        flags: u32,
        action_type: u32,
        weight: u8,
        conditions: &[FwpmFilterCondition0],
    ) -> io::Result<()> {
        let name_wide = wide_nul(name);
        let filter = FwpmFilter0 {
            filter_key: GUID::from_u128(0),
            display_data: FwpmDisplayData0 {
                name: name_wide.as_ptr(),
                description: null(),
            },
            flags,
            provider_key: null_mut(),
            provider_data: FwpByteBlob {
                size: 0,
                data: null_mut(),
            },
            layer_key: *layer_key,
            sub_layer_key: *self.sublayer_key,
            weight: FwpValue0 {
                typ: FWP_UINT8,
                value: usize::from(weight),
            },
            num_filter_conditions: u32::try_from(conditions.len()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "too many WFP conditions")
            })?,
            filter_condition: if conditions.is_empty() {
                null()
            } else {
                conditions.as_ptr()
            },
            action: FwpmAction0 {
                action_type,
                filter_type: GUID::from_u128(0),
            },
            _pad_context: 0,
            provider_context_key: GUID::from_u128(0),
            reserved: null_mut(),
            #[cfg(target_pointer_width = "32")]
            _pad_filter_id: 0,
            filter_id: 0,
            effective_weight: FwpValue0 { typ: 0, value: 0 },
        };
        // SAFETY: `self.engine` has an active BFE write transaction, `filter` and `name_wide` and
        // `conditions` (and all arena-backed blobs referenced by them) live through this call.
        let status =
            unsafe { (self.api.filter_add)(self.engine, &raw const filter, null_mut(), null_mut()) };
        check_fwp(name, status)?;
        *self.counter += 1;
        Ok(())
    }
}

const fn cond(field_key: GUID, typ: u32, value: usize) -> FwpmFilterCondition0 {
    FwpmFilterCondition0 {
        field_key,
        match_type: FWP_MATCH_EQUAL,
        condition_value: FwpValue0 { typ, value },
    }
}

const fn prefix_mask(len: u8) -> u32 {
    if len == 0 {
        0
    } else if len >= 32 {
        !0u32
    } else {
        !0u32 << (32 - len)
    }
}

const fn ipv6_prefix_mask(len: u8) -> u128 {
    if len == 0 {
        0
    } else if len >= 128 {
        !0u128
    } else {
        !0u128 << (128 - len)
    }
}

fn wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn native_guid(guid: AdapterGuid) -> GUID {
    GUID::from_u128(u128::from_be_bytes(guid.0))
}

fn check_fwp(op: &str, status: u32) -> io::Result<()> {
    if status == NO_ERROR {
        return Ok(());
    }
    let kind = if status == 5 || status == 0x8032_000d {
        io::ErrorKind::PermissionDenied
    } else {
        io::ErrorKind::Other
    };
    Err(io::Error::new(kind, format!("{op} failed: 0x{status:08x}")))
}

struct TxGuard<'a> {
    // Borrow both operations from the live API so the DLL outlives cleanup.
    abort: &'a FwpmTransactionAbort0Fn,
    close: &'a FwpmEngineClose0Fn,
    engine: *mut c_void,
    in_txn: bool,
    committed: bool,
}

impl Drop for TxGuard<'_> {
    fn drop(&mut self) {
        if self.in_txn && !self.committed {
            // SAFETY: The engine has an open transaction and both callbacks are live.
            unsafe {
                (self.abort)(self.engine);
            }
        }
        if !self.committed && !self.engine.is_null() {
            // SAFETY: `self.engine` was not transferred to `WfpSession` and is closed once.
            unsafe {
                (self.close)(self.engine);
            }
            self.engine = null_mut();
        }
    }
}

struct FwpMemGuard<'a> {
    free: FwpmFreeMemory0Fn,
    ptr: *mut c_void,
    _api: PhantomData<&'a WfpApi>,
}

impl Drop for FwpMemGuard<'_> {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `self.ptr` was allocated by BFE and `WfpApi` (`fwpuclnt.dll`) is still live.
            unsafe {
                (self.free)(&raw mut self.ptr);
            }
        }
    }
}

struct LocalFreeGuard<'a> {
    local_free: LocalFreeFn,
    ptr: *mut c_void,
    _api: PhantomData<&'a WfpApi>,
}

impl Drop for LocalFreeGuard<'_> {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `self.ptr` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`
            // and `WfpApi` (`kernel32.dll`) is still live.
            unsafe {
                (self.local_free)(self.ptr);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn x64_wfp_abi_struct_layouts_match_windows_sdk() {
        use std::mem::{align_of, offset_of, size_of};

        assert_eq!(size_of::<GUID>(), 16);
        assert_eq!(align_of::<GUID>(), 4);
        assert_eq!(size_of::<FwpByteBlob>(), 16);
        assert_eq!(size_of::<FwpV4AddrAndMask>(), 8);
        assert_eq!(size_of::<FwpV6AddrAndMask>(), 17);
        assert_eq!(size_of::<FwpValue0>(), 16);
        assert_eq!(align_of::<FwpValue0>(), 8);
        assert_eq!(size_of::<FwpRange0>(), 32);
        assert_eq!(size_of::<FwpmSession0>(), 72);
        assert_eq!(size_of::<FwpmSubLayer0>(), 72);
        assert_eq!(offset_of!(FwpmSubLayer0, provider_key), 40);
        assert_eq!(offset_of!(FwpmSubLayer0, weight), 64);
        assert_eq!(size_of::<FwpmFilterCondition0>(), 40);
        assert_eq!(offset_of!(FwpmFilterCondition0, condition_value), 24);
        assert_eq!(size_of::<FwpmAction0>(), 20);
        assert_eq!(size_of::<FwpmFilter0>(), 200);
        assert_eq!(offset_of!(FwpmFilter0, provider_key), 40);
        assert_eq!(offset_of!(FwpmFilter0, filter_condition), 120);
        assert_eq!(offset_of!(FwpmFilter0, action), 128);
        assert_eq!(offset_of!(FwpmFilter0, provider_context_key), 152);
        assert_eq!(offset_of!(FwpmFilter0, reserved), 168);
        assert_eq!(offset_of!(FwpmFilter0, filter_id), 176);
        assert_eq!(offset_of!(FwpmFilter0, effective_weight), 184);
    }

    #[test]
    fn rule_expansion_handles_dns_all_except_lan_and_misconfig_tun() {
        let specs = [WfpTunSpec {
            rules: vec![WfpLeakRule {
                kind: WfpLeakRuleKind::AllExceptLan,
                prefix: Some(WfpIpPrefix::V4(WfpIpv4Prefix {
                    addr: Ipv4Addr::new(192, 168, 1, 99),
                    prefix_len: 24,
                })),
            }],
            has_ipv4_routes: true,
            has_ipv6_routes: true,
        }];
        let expanded = expand_specs(&specs);
        assert_eq!(expanded.len(), 4);
        assert!(expanded_blocks_dns(&expanded));
        assert_eq!(
            expanded[0].prefix,
            Some(WfpIpPrefix::V4(WfpIpv4Prefix {
                addr: Ipv4Addr::new(192, 168, 1, 0),
                prefix_len: 24,
            }))
        );

        let lan = lan_within(&[WfpIpv4Prefix {
            addr: Ipv4Addr::new(192, 168, 1, 0),
            prefix_len: 24,
        }]);
        assert_eq!(
            lan,
            vec![WfpIpv4Prefix {
                addr: Ipv4Addr::new(192, 168, 1, 0),
                prefix_len: 24,
            }]
        );

        let lan_v6 = lan_v6_within(&[WfpIpv6Prefix {
            addr: Ipv6Addr::new(0xfd12, 0x3456, 0, 0, 0, 0, 0, 1),
            prefix_len: 64,
        }]);
        assert_eq!(
            lan_v6,
            vec![WfpIpv6Prefix {
                addr: Ipv6Addr::new(0xfd12, 0x3456, 0, 0, 0, 0, 0, 0),
                prefix_len: 64,
            }]
        );

        let routed_misconfig = expand_specs(&[WfpTunSpec {
            rules: vec![WfpLeakRule {
                kind: WfpLeakRuleKind::MisconfigTun,
                prefix: None,
            }],
            has_ipv4_routes: true,
            has_ipv6_routes: true,
        }]);
        assert_eq!(routed_misconfig, Vec::new());

        let v6_only_unrouted_misconfig = expand_specs(&[WfpTunSpec {
            rules: vec![WfpLeakRule {
                kind: WfpLeakRuleKind::MisconfigTun,
                prefix: None,
            }],
            has_ipv4_routes: true,
            has_ipv6_routes: false,
        }]);
        assert_eq!(
            v6_only_unrouted_misconfig,
            vec![WfpLeakRule {
                kind: WfpLeakRuleKind::MisconfigTun,
                prefix: Some(WfpIpPrefix::V6(WfpIpv6Prefix {
                    addr: Ipv6Addr::UNSPECIFIED,
                    prefix_len: 0,
                })),
            }]
        );

        let unrouted_misconfig = expand_specs(&[WfpTunSpec {
            rules: vec![WfpLeakRule {
                kind: WfpLeakRuleKind::MisconfigTun,
                prefix: None,
            }],
            has_ipv4_routes: false,
            has_ipv6_routes: false,
        }]);
        assert_eq!(unrouted_misconfig.len(), 1);
    }

    #[test]
    fn prefix_mask_and_system_dll_reject_out_of_bounds_inputs() {
        assert_eq!(prefix_mask(0), 0);
        assert_eq!(prefix_mask(24), 0xffff_ff00);
        assert_eq!(prefix_mask(32), u32::MAX);
        assert_eq!(prefix_mask(33), u32::MAX);
        assert_eq!(
            SystemDll::load("kernel32\0.dll").err().map(|e| e.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
        let kernel32 = SystemDll::load("kernel32.dll").expect("load kernel32.dll");
        // SAFETY: `proc` validates and rejects interior NUL before calling `GetProcAddress`.
        let bad_proc: io::Result<LocalFreeFn> = unsafe { kernel32.proc("Local\0Free") };
        assert_eq!(
            bad_proc.err().map(|e| e.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
    }
}
