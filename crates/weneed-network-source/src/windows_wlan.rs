// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Windows dynamic `wlanapi.dll` Wi-Fi SSID/BSSID and metered/constrained network probes.
//!
//! `wlanapi.dll` is NEVER statically linked; it is loaded dynamically via `LoadLibraryExW`
//! with `LOAD_LIBRARY_SEARCH_SYSTEM32` so Windows Server / Nano / Wi-Fi-less hosts degrade
//! cleanly with `None` instead of failing to load or panicking.

use std::ffi::c_void;
use std::mem::{align_of, size_of};
use std::ptr::{null_mut, without_provenance_mut};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::core::GUID;

const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
const WLAN_API_VERSION_2: u32 = 2;
const WLAN_INTERFACE_STATE_CONNECTED: i32 = 1;
const WLAN_INTF_OPCODE_CURRENT_CONNECTION: i32 = 7;
const DOT11_SSID_MAX_LENGTH: usize = 32;
const MAX_WLAN_INTERFACES: usize = 256;

const ERROR_SUCCESS: u32 = 0;
const KEY_READ: u32 = 0x0002_0019;
const REG_DWORD: u32 = 4;

// Predefined Windows registry root handle (`HKEY_LOCAL_MACHINE = 0x80000002`).
const HKEY_LOCAL_MACHINE_VALUE: usize = 0x8000_0002;

// NLM_CONNECTION_COST_* policy values used by Windows DefaultMediaCost and DusmSvc UserCost.
const NLM_COST_UNRESTRICTED: u32 = 1;
const NLM_COST_FIXED: u32 = 2;
const NLM_COST_VARIABLE: u32 = 4;

// IANA / Windows MIB `IfType` constants.
const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
const IF_TYPE_IEEE80211: u32 = 71;
const IF_TYPE_WWANPP: u32 = 243;
const IF_TYPE_WWANPP2: u32 = 244;

type Hmodule = *mut c_void;
type Hkey = *mut c_void;

type WlanOpenHandleFn = unsafe extern "system" fn(u32, *mut c_void, *mut u32, *mut HANDLE) -> u32;
type WlanCloseHandleFn = unsafe extern "system" fn(HANDLE, *mut c_void) -> u32;
type WlanEnumInterfacesFn =
    unsafe extern "system" fn(HANDLE, *mut c_void, *mut *mut c_void) -> u32;
type WlanQueryInterfaceFn = unsafe extern "system" fn(
    HANDLE,
    *const GUID,
    i32,
    *mut c_void,
    *mut u32,
    *mut *mut c_void,
    *mut u32,
) -> u32;
type WlanFreeMemoryFn = unsafe extern "system" fn(*mut c_void);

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

#[link(name = "advapi32")]
unsafe extern "system" {
    fn RegOpenKeyExW(
        h_key: Hkey,
        lp_sub_key: *const u16,
        ul_options: u32,
        sam_desired: u32,
        phk_result: *mut Hkey,
    ) -> u32;
    fn RegQueryValueExW(
        h_key: Hkey,
        lp_value_name: *const u16,
        lp_reserved: *mut u32,
        lp_type: *mut u32,
        lp_data: *mut u8,
        lpcb_data: *mut u32,
    ) -> u32;
    fn RegCloseKey(h_key: Hkey) -> u32;
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Dot11Ssid {
    ssid_length: u32,
    ssid: [u8; DOT11_SSID_MAX_LENGTH],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WlanAssociationAttributes {
    dot11_ssid: Dot11Ssid,
    dot11_bss_type: i32,
    dot11_bssid: [u8; 6],
    dot11_phy_type: i32,
    dot11_phy_index: u32,
    wlan_signal_quality: u32,
    rx_rate: u32,
    tx_rate: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WlanSecurityAttributes {
    security_enabled: i32,
    onex_enabled: i32,
    dot11_auth_algorithm: i32,
    dot11_cipher_algorithm: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WlanConnectionAttributes {
    is_state: i32,
    wlan_connection_mode: i32,
    str_profile_name: [u16; 256],
    wlan_association_attributes: WlanAssociationAttributes,
    wlan_security_attributes: WlanSecurityAttributes,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WlanInterfaceInfo {
    interface_guid: GUID,
    str_interface_description: [u16; 256],
    is_state: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WlanInterfaceInfoListHeader {
    number_of_items: u32,
    index: u32,
}

const _: () = {
    assert!(size_of::<Dot11Ssid>() == 36);
    assert!(size_of::<WlanAssociationAttributes>() == 68);
    assert!(size_of::<WlanSecurityAttributes>() == 16);
    assert!(size_of::<WlanConnectionAttributes>() == 604);
    assert!(size_of::<WlanInterfaceInfo>() == 532);
    assert!(size_of::<WlanInterfaceInfoListHeader>() == 8);
    assert!(align_of::<WlanInterfaceInfo>() <= size_of::<WlanInterfaceInfoListHeader>());
};

struct OwnedModule(Hmodule);

impl Drop for OwnedModule {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was returned non-null by `LoadLibraryExW` and is freed once here.
            unsafe {
                let _ = FreeLibrary(self.0);
            }
        }
    }
}

struct WlanApi {
    _module: OwnedModule,
    open_handle: WlanOpenHandleFn,
    close_handle: WlanCloseHandleFn,
    enum_interfaces: WlanEnumInterfacesFn,
    query_interface: WlanQueryInterfaceFn,
    free_memory: WlanFreeMemoryFn,
}

impl WlanApi {
    fn load() -> Option<Self> {
        const DLL_NAME: [u16; 12] = [
            b'w' as u16,
            b'l' as u16,
            b'a' as u16,
            b'n' as u16,
            b'a' as u16,
            b'p' as u16,
            b'i' as u16,
            b'.' as u16,
            b'd' as u16,
            b'l' as u16,
            b'l' as u16,
            0,
        ];
        // SAFETY: `DLL_NAME` is a NUL-terminated UTF-16 string and `LOAD_LIBRARY_SEARCH_SYSTEM32`
        // restricts loading strictly to Windows System32 (mitigating DLL search-order hijacking).
        let raw_mod =
            unsafe { LoadLibraryExW(DLL_NAME.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if raw_mod.is_null() {
            return None;
        }
        let module = OwnedModule(raw_mod);

        let open_ptr = resolve_proc(module.0, b"WlanOpenHandle\0")?;
        let close_ptr = resolve_proc(module.0, b"WlanCloseHandle\0")?;
        let enum_ptr = resolve_proc(module.0, b"WlanEnumInterfaces\0")?;
        let query_ptr = resolve_proc(module.0, b"WlanQueryInterface\0")?;
        let free_ptr = resolve_proc(module.0, b"WlanFreeMemory\0")?;

        // SAFETY: Each symbol was resolved by exact exported name from `wlanapi.dll` in System32
        // and matches the documented Win32 `wlanapi.h` `extern "system"` calling convention.
        let open_handle: WlanOpenHandleFn = unsafe { std::mem::transmute(open_ptr) };
        // SAFETY: Same Win32 `wlanapi.h` signature guarantee for `WlanCloseHandle`.
        let close_handle: WlanCloseHandleFn = unsafe { std::mem::transmute(close_ptr) };
        // SAFETY: Same Win32 `wlanapi.h` signature guarantee for `WlanEnumInterfaces`.
        let enum_interfaces: WlanEnumInterfacesFn = unsafe { std::mem::transmute(enum_ptr) };
        // SAFETY: Same Win32 `wlanapi.h` signature guarantee for `WlanQueryInterface`.
        let query_interface: WlanQueryInterfaceFn = unsafe { std::mem::transmute(query_ptr) };
        // SAFETY: Same Win32 `wlanapi.h` signature guarantee for `WlanFreeMemory`.
        let free_memory: WlanFreeMemoryFn = unsafe { std::mem::transmute(free_ptr) };

        Some(Self {
            _module: module,
            open_handle,
            close_handle,
            enum_interfaces,
            query_interface,
            free_memory,
        })
    }
}

fn resolve_proc(module: Hmodule, name_nul: &[u8]) -> Option<*const c_void> {
    if name_nul.last() != Some(&0) {
        return None;
    }
    // SAFETY: `module` is a live `HMODULE` and `name_nul` is NUL-terminated ASCII.
    let ptr = unsafe { GetProcAddress(module, name_nul.as_ptr()) };
    (!ptr.is_null()).then_some(ptr)
}

struct OwnedWlanClient<'a> {
    api: &'a WlanApi,
    handle: HANDLE,
}

impl Drop for OwnedWlanClient<'_> {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `self.handle` was returned by `WlanOpenHandle`, `self.api` keeps
            // `wlanapi.dll` loaded for `'a`, and the handle is closed once here.
            unsafe {
                let _ = (self.api.close_handle)(self.handle, null_mut());
            }
        }
    }
}

struct OwnedWlanMemory<'a> {
    api: &'a WlanApi,
    ptr: *mut c_void,
}

impl Drop for OwnedWlanMemory<'_> {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `self.ptr` was allocated by `wlanapi.dll`, `self.api` keeps the DLL loaded
            // for `'a`, and `WlanFreeMemory` is invoked exactly once on drop.
            unsafe {
                (self.api.free_memory)(self.ptr);
            }
        }
    }
}

struct OwnedRegKey(Hkey);

impl Drop for OwnedRegKey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was opened by `RegOpenKeyExW` and is closed once here.
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

/// Active Windows Wi-Fi association attributes queried from `wlanapi.dll`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WindowsWifiConnection {
    /// Canonical lowercase adapter GUID without braces (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`).
    pub interface_guid: String,
    /// Active Windows WLAN profile name (when non-empty).
    pub profile_name: Option<String>,
    /// Associated Wi-Fi SSID (bounded `<= 32` IEEE 802.11 octets, UTF-8 lossy).
    pub ssid: Option<String>,
    /// Associated Wi-Fi AP BSSID in lowercase colon-separated MAC format (`aa:bb:cc:dd:ee:ff`).
    pub bssid: Option<String>,
}

/// Windows network cost / metered / data-limit policy probe outcome.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WindowsNetworkCost {
    /// `Some(true)` if Windows marks this connection/media as metered (Fixed/Variable cost),
    /// `Some(false)` if explicitly Unrestricted, `None` when unknown/unavailable.
    pub is_expensive: Option<bool>,
    /// `Some(true)` if Windows explicitly indicates over/approaching data limit,
    /// `None` when Windows exposes no constrained/low-data signal.
    pub is_constrained: Option<bool>,
}

fn format_guid_lower(guid: &GUID) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        guid.data1,
        guid.data2,
        guid.data3,
        guid.data4[0],
        guid.data4[1],
        guid.data4[2],
        guid.data4[3],
        guid.data4[4],
        guid.data4[5],
        guid.data4[6],
        guid.data4[7]
    )
}

/// Normalizes a Windows adapter GUID (`"{...}"` or bare GUID) to canonical lowercase without braces.
#[must_use]
pub fn normalize_adapter_guid(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(raw.trim());
    if trimmed.len() != 36 {
        return None;
    }
    let bytes = trimmed.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        let expect_dash = matches!(idx, 8 | 13 | 18 | 23);
        if expect_dash {
            if b != b'-' {
                return None;
            }
        } else if !b.is_ascii_hexdigit() {
            return None;
        }
    }
    Some(trimmed.to_ascii_lowercase())
}

fn format_dot11_ssid(ssid: &Dot11Ssid) -> Option<String> {
    let len = usize::try_from(ssid.ssid_length).ok()?;
    if len == 0 || len > DOT11_SSID_MAX_LENGTH {
        return None;
    }
    let slice = ssid.ssid.get(..len)?;
    let text = String::from_utf8_lossy(slice);
    (!text.is_empty()).then(|| text.into_owned())
}

fn format_dot11_bssid(bssid: [u8; 6]) -> Option<String> {
    if bssid == [0; 6] {
        return None;
    }
    Some(format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5]
    ))
}

fn decode_wide_nul_terminated(buf: &[u16]) -> Option<String> {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    if end == 0 {
        return None;
    }
    let text = String::from_utf16_lossy(buf.get(..end)?);
    (!text.is_empty()).then_some(text)
}

fn to_wide_nul(text: &str) -> Option<Vec<u16>> {
    if text.contains('\0') {
        return None;
    }
    let mut wide: Vec<u16> = text.encode_utf16().collect();
    wide.push(0);
    Some(wide)
}

/// Queries all currently connected Windows Wi-Fi interfaces via dynamically loaded `wlanapi.dll`.
///
/// Gracefully returns an empty `Vec` if `wlanapi.dll` is unavailable, `WlanSvc` is stopped,
/// access is denied, or no Wi-Fi interface is connected. Never panics or fails hard.
#[must_use]
pub fn query_connected_wifi_interfaces() -> Vec<WindowsWifiConnection> {
    observe_wifi_interfaces().connections
}

/// Describes the quality of this particular WLAN observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WifiObservationStatus {
    Complete,
    Unavailable,
    Failed,
}

pub struct WifiObservation {
    pub connections: Vec<WindowsWifiConnection>,
    pub status: WifiObservationStatus,
}

impl WifiObservation {
    fn empty(status: WifiObservationStatus) -> Self {
        Self { connections: Vec::new(), status }
    }
}

/// Preserve data from other interfaces if reading one connected network fails.
#[must_use]
pub fn observe_wifi_interfaces() -> WifiObservation {
    use WifiObservationStatus::{Complete, Failed, Unavailable};
    let Some(api) = WlanApi::load() else {
        return WifiObservation::empty(Unavailable);
    };
    let mut negotiated: u32 = 0;
    let mut raw_client: HANDLE = null_mut();
    // SAFETY: `negotiated` and `raw_client` are valid writable stack pointers; reserved is NULL.
    let rc = unsafe {
        (api.open_handle)(
            WLAN_API_VERSION_2,
            null_mut(),
            &raw mut negotiated,
            &raw mut raw_client,
        )
    };
    if rc != ERROR_SUCCESS || raw_client.is_null() {
        return WifiObservation::empty(Failed);
    }
    let client = OwnedWlanClient {
        api: &api,
        handle: raw_client,
    };

    let mut raw_list: *mut c_void = null_mut();
    // SAFETY: `client.handle` is an open WLAN handle and `raw_list` is a writable out-pointer.
    let enum_rc = unsafe { (api.enum_interfaces)(client.handle, null_mut(), &raw mut raw_list) };
    if enum_rc != ERROR_SUCCESS || raw_list.is_null() {
        return WifiObservation::empty(Failed);
    }
    let _list_guard = OwnedWlanMemory {
        api: &api,
        ptr: raw_list,
    };
    if !raw_list.cast::<WlanInterfaceInfoListHeader>().is_aligned() {
        return WifiObservation::empty(Failed);
    }
    // SAFETY: `raw_list` is non-null, aligned, and initialized by `WlanEnumInterfaces` with at
    // least the 8-byte `WLAN_INTERFACE_INFO_LIST` header (`dwNumberOfItems`, `dwIndex`).
    let header = unsafe { *raw_list.cast::<WlanInterfaceInfoListHeader>() };
    let Ok(count) = usize::try_from(header.number_of_items) else {
        return WifiObservation::empty(Failed);
    };
    if count == 0 {
        return WifiObservation::empty(Complete);
    }
    if count > MAX_WLAN_INTERFACES {
        return WifiObservation::empty(Failed);
    }
    // SAFETY: `WlanEnumInterfaces` allocates `count` contiguous `WLAN_INTERFACE_INFO` entries
    // immediately following the 8-byte header (`align_of::<WlanInterfaceInfo>() == 4 <= 8`),
    // and `_list_guard` keeps `raw_list` live throughout this slice borrow.
    let entries = unsafe {
        let base = raw_list
            .byte_add(size_of::<WlanInterfaceInfoListHeader>())
            .cast::<WlanInterfaceInfo>();
        std::slice::from_raw_parts(base, count)
    };

    let mut out = Vec::new();
    let mut status = Complete;
    for entry in entries {
        if entry.is_state != WLAN_INTERFACE_STATE_CONNECTED {
            continue;
        }
        let mut data_size: u32 = 0;
        let mut raw_data: *mut c_void = null_mut();
        let mut value_type: u32 = 0;
        // SAFETY: `client.handle` is valid, `&entry.interface_guid` points to a live `GUID`,
        // and out-pointers `data_size`, `raw_data`, `value_type` are writable stack storage.
        let qrc = unsafe {
            (api.query_interface)(
                client.handle,
                &raw const entry.interface_guid,
                WLAN_INTF_OPCODE_CURRENT_CONNECTION,
                null_mut(),
                &raw mut data_size,
                &raw mut raw_data,
                &raw mut value_type,
            )
        };
        if qrc != ERROR_SUCCESS || raw_data.is_null() {
            status = Failed;
            continue;
        }
        let _data_guard = OwnedWlanMemory {
            api: &api,
            ptr: raw_data,
        };
        if !usize::try_from(data_size)
            .is_ok_and(|sz| sz >= size_of::<WlanConnectionAttributes>())
            || !raw_data.cast::<WlanConnectionAttributes>().is_aligned()
        {
            status = Failed;
            continue;
        }
        // SAFETY: `raw_data` is non-null, aligned for `WlanConnectionAttributes`, verified to
        // hold at least `size_of::<WlanConnectionAttributes>()` bytes, and kept live by `_data_guard`.
        let attrs = unsafe { &*raw_data.cast::<WlanConnectionAttributes>() };
        if attrs.is_state != WLAN_INTERFACE_STATE_CONNECTED {
            continue;
        }
        let assoc = &attrs.wlan_association_attributes;
        out.push(WindowsWifiConnection {
            interface_guid: format_guid_lower(&entry.interface_guid),
            profile_name: decode_wide_nul_terminated(&attrs.str_profile_name),
            ssid: format_dot11_ssid(&assoc.dot11_ssid),
            bssid: format_dot11_bssid(assoc.dot11_bssid),
        });
    }
    WifiObservation { connections: out, status }
}

fn open_hklm_subkey(subkey: &str) -> Option<OwnedRegKey> {
    let wide = to_wide_nul(subkey)?;
    let mut handle: Hkey = null_mut();
    let hklm = without_provenance_mut::<c_void>(HKEY_LOCAL_MACHINE_VALUE);
    // SAFETY: `hklm` is the Win32 predefined `HKEY_LOCAL_MACHINE` handle, `wide` is a
    // NUL-terminated UTF-16 path, and `handle` is a writable out-pointer.
    let rc = unsafe { RegOpenKeyExW(hklm, wide.as_ptr(), 0, KEY_READ, &raw mut handle) };
    if rc != ERROR_SUCCESS || handle.is_null() {
        return None;
    }
    Some(OwnedRegKey(handle))
}

fn query_reg_dword(key: &OwnedRegKey, value_name: &str) -> Option<u32> {
    let wide = to_wide_nul(value_name)?;
    let mut reg_type: u32 = 0;
    let mut buf = [0_u8; 4];
    let mut len: u32 = 4;
    // SAFETY: `key.0` is a live registry handle, `wide` is NUL-terminated UTF-16, and
    // `buf` provides 4 writable bytes matching `len`.
    let rc = unsafe {
        RegQueryValueExW(
            key.0,
            wide.as_ptr(),
            null_mut(),
            &raw mut reg_type,
            buf.as_mut_ptr(),
            &raw mut len,
        )
    };
    if rc != ERROR_SUCCESS || reg_type != REG_DWORD || len != 4 {
        return None;
    }
    Some(u32::from_ne_bytes(buf))
}

const fn classify_nlm_cost_dword(cost: u32) -> Option<bool> {
    match cost {
        NLM_COST_UNRESTRICTED => Some(false),
        NLM_COST_FIXED | NLM_COST_VARIABLE => Some(true),
        _ => None,
    }
}

fn probe_dusm_profile_key(path: &str) -> WindowsNetworkCost {
    let Some(key) = open_hklm_subkey(path) else {
        return WindowsNetworkCost::default();
    };
    let is_expensive = query_reg_dword(&key, "UserCost").and_then(classify_nlm_cost_dword);
    let over_limit = query_reg_dword(&key, "OverDataLimit").is_some_and(|v| v != 0);
    let approaching_limit = query_reg_dword(&key, "ApproachingDataLimit").is_some_and(|v| v != 0);
    let is_constrained = (over_limit || approaching_limit).then_some(true);
    WindowsNetworkCost {
        is_expensive,
        is_constrained,
    }
}

fn probe_default_media_cost(if_type: u32) -> Option<bool> {
    let key = open_hklm_subkey(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\DefaultMediaCost",
    )?;
    match if_type {
        IF_TYPE_IEEE80211 => query_reg_dword(&key, "WiFi").and_then(classify_nlm_cost_dword),
        IF_TYPE_WWANPP | IF_TYPE_WWANPP2 => query_reg_dword(&key, "4G")
            .and_then(classify_nlm_cost_dword)
            .or_else(|| query_reg_dword(&key, "3G").and_then(classify_nlm_cost_dword)),
        IF_TYPE_ETHERNET_CSMACD => {
            query_reg_dword(&key, "Ethernet").and_then(classify_nlm_cost_dword)
        }
        _ => None,
    }
}

/// Probes Windows metered (`is_expensive`) and data-limit (`is_constrained`) policy for an adapter
/// using read-only COM-free Windows registry policy tables (`DusmSvc\Profiles` + `DefaultMediaCost`).
///
/// Gracefully returns `WindowsNetworkCost { is_expensive: None, is_constrained: None }` when
/// policy keys are inaccessible or not applicable, without error or panic.
#[must_use]
pub fn probe_adapter_network_cost(
    adapter_guid: &str,
    if_type: u32,
    active_wlan_profile: Option<&str>,
) -> WindowsNetworkCost {
    let mut cost = WindowsNetworkCost::default();

    if let Some(guid) = normalize_adapter_guid(adapter_guid) {
        let upper = guid.to_ascii_uppercase();
        if let Some(profile) = active_wlan_profile.filter(|p| {
            !p.is_empty() && p.len() <= 255 && !p.contains('\\') && !p.contains('\0')
        }) {
            let path = format!(r"SOFTWARE\Microsoft\DusmSvc\Profiles\{{{upper}}}\{profile}");
            cost = probe_dusm_profile_key(&path);
        }
        if cost.is_expensive.is_none() || cost.is_constrained.is_none() {
            let wildcard_path = format!(r"SOFTWARE\Microsoft\DusmSvc\Profiles\{{{upper}}}\*");
            let fallback = probe_dusm_profile_key(&wildcard_path);
            if cost.is_expensive.is_none() {
                cost.is_expensive = fallback.is_expensive;
            }
            if cost.is_constrained.is_none() {
                cost.is_constrained = fallback.is_constrained;
            }
        }
    }

    if cost.is_expensive.is_none() {
        cost.is_expensive = probe_default_media_cost(if_type);
    }
    cost
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_guid_and_formats_ssid_bssid_safely() {
        assert_eq!(
            normalize_adapter_guid("{A1B2C3D4-E5F6-1234-5678-90ABCDEF1234}"),
            Some("a1b2c3d4-e5f6-1234-5678-90abcdef1234".to_owned())
        );
        assert_eq!(
            normalize_adapter_guid("a1b2c3d4-e5f6-1234-5678-90abcdef1234"),
            Some("a1b2c3d4-e5f6-1234-5678-90abcdef1234".to_owned())
        );
        // Reject malformed or path-traversal strings.
        assert_eq!(normalize_adapter_guid(r"..\..\System"), None);
        assert_eq!(normalize_adapter_guid("not-a-guid"), None);

        let mut ssid = Dot11Ssid {
            ssid_length: 10,
            ssid: [0; 32],
        };
        ssid.ssid[..10].copy_from_slice(b"OfficeWiFi");
        assert_eq!(format_dot11_ssid(&ssid).as_deref(), Some("OfficeWiFi"));

        // Reject out-of-bounds SSID length (> 32) and empty SSID.
        ssid.ssid_length = 33;
        assert_eq!(format_dot11_ssid(&ssid), None);
        ssid.ssid_length = 0;
        assert_eq!(format_dot11_ssid(&ssid), None);

        assert_eq!(
            format_dot11_bssid([0xAA, 0x0b, 0xCC, 0x00, 0x11, 0xFF]).as_deref(),
            Some("aa:0b:cc:00:11:ff")
        );
        assert_eq!(format_dot11_bssid([0; 6]), None);
    }

    #[test]
    fn classifies_nlm_cost_values_and_probes_host_without_panicking() {
        assert_eq!(classify_nlm_cost_dword(0), None);
        assert_eq!(classify_nlm_cost_dword(NLM_COST_UNRESTRICTED), Some(false));
        assert_eq!(classify_nlm_cost_dword(NLM_COST_FIXED), Some(true));
        assert_eq!(classify_nlm_cost_dword(NLM_COST_VARIABLE), Some(true));
        assert_eq!(classify_nlm_cost_dword(99), None);

        // Live Windows host probe must gracefully succeed or degrade to empty without panicking.
        let conns = query_connected_wifi_interfaces();
        for conn in &conns {
            assert!(normalize_adapter_guid(&conn.interface_guid).is_some());
            if let Some(ref bssid) = conn.bssid {
                assert_eq!(bssid.len(), 17);
            }
        }
        let eth_cost = probe_adapter_network_cost(
            "{00000000-0000-0000-0000-000000000000}",
            IF_TYPE_ETHERNET_CSMACD,
            None,
        );
        // On hosts without a user data-limit flag, `is_constrained` remains `None` (honest UNKNOWN).
        assert_eq!(eth_cost.is_constrained, None);
    }
}

#[cfg(test)]
mod nlm_variable_cost_flag_tests {
    use super::classify_nlm_cost_dword;

    #[test]
    fn variable_cost_flag_matches_nlm_connection_cost_spec() {
        assert!(
            classify_nlm_cost_dword(4) == Some(true),
            "nlm variable metered cost flag is 4 not 3"
        );
        assert!(
            classify_nlm_cost_dword(3).is_none(),
            "nlm variable metered cost flag is 4 not 3"
        );
    }

    #[test]
    fn unrestricted_fixed_and_unknown_cost_controls_hold() {
        assert!(
            classify_nlm_cost_dword(1) == Some(false),
            "unrestricted nlm cost one is not metered"
        );
        assert!(
            classify_nlm_cost_dword(2) == Some(true),
            "fixed nlm cost two is metered"
        );
        assert!(
            classify_nlm_cost_dword(0).is_none(),
            "zero unknown cost must be rejected"
        );
        assert!(
            classify_nlm_cost_dword(5).is_none(),
            "five non-nlm cost must be rejected"
        );
        assert!(
            classify_nlm_cost_dword(99).is_none(),
            "unknown ninety nine cost must be rejected"
        );
    }
}
