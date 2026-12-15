// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

// Adapter enumeration follows the Windows network collector.
// Unsafe is confined to this platform boundary; borrowed OS pointers never escape.
mod process_owner;
mod security;
mod socket_tuning;
#[cfg(test)]
mod tests;

pub(crate) use process_owner::find_windows_socket_process_owner;
pub use process_owner::{process_open_handles, process_rss_bytes};
pub use security::{
    PipeDaclReport, create_with_strict_pipe_dacl, create_with_strict_pipe_security_attributes,
    inspect_pipe_dacl_allowed_sids, load_windows_system_root_certs, set_system_clock_unix_ms,
    verify_strict_pipe_dacl,
};
pub(crate) use socket_tuning::inject_windows_tcp_spoof_decoy;
pub use socket_tuning::{
    apply_windows_socket_tuning, bind_windows_unicast_if, connect_windows_tfo_blocking,
    query_windows_host_interfaces,
};
#[cfg(any(test, feature = "test-support"))]
pub use socket_tuning::bind_windows_test_tcp_stream;

use crate::{Completeness, FactScope, FixedIpv4ValidationError, Observation, ScopeSnapshot};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::c_void;
use std::mem::{align_of, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    ERROR_BUFFER_OVERFLOW, ERROR_NOT_FOUND, HANDLE, INVALID_HANDLE_VALUE, NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, ConvertInterfaceLuidToGuid, FreeMibTable,
    GAA_FLAG_INCLUDE_ALL_INTERFACES, GAA_FLAG_INCLUDE_PREFIX, GetAdaptersAddresses,
    GetIfEntry2, GetIpForwardTable2, GetUnicastIpAddressEntry, IP_ADAPTER_ADDRESSES_LH,
    IP_ADAPTER_DNS_SERVER_ADDRESS_XP, IP_ADAPTER_UNICAST_ADDRESS_LH, MIB_IF_ROW2,
    MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
    MibInitialNotification, NotifyIpInterfaceChange, NotifyRouteChange2,
    NotifyUnicastIpAddressChange,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET, SOCKET_ADDRESS,
};

struct AddressFact {
    family: u16,
    address: String,
    scope_id: Option<u32>,
}

fn luid_value(luid: NET_LUID_LH) -> u64 {
    // SAFETY: `NET_LUID_LH` is a C union of `Value: u64` and its 64-bit `Info` bitfield;
    // every initialized `NET_LUID_LH` has a valid `u64` representation in `Value`.
    unsafe { luid.Value }
}

pub(super) fn in_buf(addr: usize, bytes: usize, start: usize, end: usize) -> bool {
    addr >= start && addr.checked_add(bytes).is_some_and(|last| last <= end)
}

/// Validates that `ptr` is non-null and wholly within `[start, end)` of an initialized
/// OS-populated buffer, then reads `T` with `read_unaligned` (32-bit Windows WOW64
/// `GetAdaptersAddresses` may place 8-byte-aligned structs like `IP_ADAPTER_ADDRESSES_LH`
/// at 4-byte-aligned offsets inside the returned buffer).
///
/// # Safety
/// `[start, end)` must delimit a live, initialized allocation containing valid
/// bit patterns for `T` at `ptr` (when `ptr` lies within `[start, end)`).
pub(super) unsafe fn checked_buf_read<T: Copy>(
    ptr: *const T,
    start: usize,
    end: usize,
) -> Result<T, &'static str> {
    if ptr.is_null() || !in_buf(ptr.addr(), size_of::<T>(), start, end) {
        return Err("Win32 inventory pointer outside buffer");
    }
    // SAFETY: Pointer is non-null and verified wholly within `[start, end)`.
    Ok(unsafe { std::ptr::read_unaligned(ptr) })
}

pub(super) fn fetch_adapters_addresses_buffer(flags: u32) -> Result<Vec<u64>, String> {
    const {
        assert!(align_of::<IP_ADAPTER_ADDRESSES_LH>() <= align_of::<u64>());
    }
    let mut bytes = 0u32;
    // SAFETY: Sizing query passes null output buffer and valid writable `&raw mut bytes`.
    let first = unsafe {
        GetAdaptersAddresses(u32::from(AF_UNSPEC), flags, null(), null_mut(), &raw mut bytes)
    };
    if first == NO_ERROR && bytes == 0 {
        return Ok(Vec::new());
    }
    if first != ERROR_BUFFER_OVERFLOW && first != NO_ERROR {
        return Err(format!("sizing Win32={first}"));
    }
    for _ in 0..4 {
        if bytes == 0 {
            return Ok(Vec::new());
        }
        if bytes > 16 * 1024 * 1024 {
            return Err("adapter inventory exceeds 16MiB cap".into());
        }
        let mut storage = vec![0u64; (bytes as usize).div_ceil(size_of::<u64>())];
        let mut actual = bytes;
        // SAFETY: `storage` is zero-initialized, 8-byte aligned (>= align of
        // `IP_ADAPTER_ADDRESSES_LH`), and at least `actual` bytes long.
        let code = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                flags,
                null(),
                storage.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &raw mut actual,
            )
        };
        if code == ERROR_BUFFER_OVERFLOW {
            bytes = actual;
            continue;
        }
        if code != NO_ERROR {
            return Err(format!("query Win32={code}"));
        }
        return Ok(storage);
    }
    Err("adapter inventory changed during bounded retries".into())
}

fn guid_text(guid: &windows_sys::core::GUID) -> String {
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

fn matches_fixed_interface(row: &MIB_IF_ROW2, index: u32, luid: u64, guid: &str) -> bool {
    row.InterfaceIndex == index
        && luid_value(row.InterfaceLuid) == luid
        && guid_text(&row.InterfaceGuid).eq_ignore_ascii_case(guid)
        && row.OperStatus == 1
}

fn usable_fixed_address(row: &MIB_UNICASTIPADDRESS_ROW, index: u32, luid: u64) -> bool {
    row.InterfaceIndex == index
        && luid_value(row.InterfaceLuid) == luid
        && matches!(row.DadState, 3 | 4)
        && row.ValidLifetime != 0
}

/// Rechecks the pinned interface and exact source address using two bounded
/// point queries, without re-enumerating routes, DNS, or other adapters.
/// These are current observations, not an atomic lock against OS deletion;
/// callers retain their monitor/lease publication and post-protection fences.
///
/// # Errors
/// Distinguishes confirmed unavailable facts from an unsuccessful OS query.
pub fn validate_fixed_ipv4(
    interface_index: u32,
    expected_luid: u64,
    expected_adapter_guid: &str,
    local: Ipv4Addr,
) -> Result<(), FixedIpv4ValidationError> {
    if interface_index == 0 || expected_luid == 0 {
        return Err(FixedIpv4ValidationError::InterfaceUnavailable);
    }
    let mut interface = MIB_IF_ROW2 {
        InterfaceIndex: interface_index,
        ..MIB_IF_ROW2::default()
    };
    // SAFETY: IP Helper writes only this stack-owned initialized structure;
    // no borrowed OS address or callback is retained after the call.
    let result = unsafe { GetIfEntry2(&raw mut interface) };
    if result != NO_ERROR {
        return Err(if result == ERROR_NOT_FOUND {
            FixedIpv4ValidationError::InterfaceUnavailable
        } else {
            FixedIpv4ValidationError::QueryFailed(result)
        });
    }
    if !matches_fixed_interface(
        &interface,
        interface_index,
        expected_luid,
        expected_adapter_guid,
    ) {
        return Err(FixedIpv4ValidationError::InterfaceUnavailable);
    }
    let mut address = MIB_UNICASTIPADDRESS_ROW {
        InterfaceLuid: interface.InterfaceLuid,
        InterfaceIndex: interface_index,
        ..MIB_UNICASTIPADDRESS_ROW::default()
    };
    let mut native_address = SOCKADDR_IN {
        sin_family: AF_INET,
        ..SOCKADDR_IN::default()
    };
    native_address.sin_addr.S_un.S_addr = u32::from_ne_bytes(local.octets());
    address.Address = SOCKADDR_INET {
        Ipv4: native_address,
    };
    // SAFETY: `address` is a stack-owned initialized `MIB_UNICASTIPADDRESS_ROW`.
    let result = unsafe { GetUnicastIpAddressEntry(&raw mut address) };
    if result != NO_ERROR {
        return Err(if result == ERROR_NOT_FOUND {
            FixedIpv4ValidationError::SourceAddressUnavailable
        } else {
            FixedIpv4ValidationError::QueryFailed(result)
        });
    }
    if !usable_fixed_address(&address, interface_index, expected_luid) {
        return Err(FixedIpv4ValidationError::SourceAddressUnavailable);
    }
    Ok(())
}

/// Validates that `local` is an active, usable unicast IPv6 address bound to the expected interface.
///
/// # Errors
/// Returns `InterfaceUnavailable`, `SourceAddressUnavailable`, or `QueryFailed(win32_code)`.
pub fn validate_fixed_ipv6(
    interface_index: u32,
    expected_luid: u64,
    expected_adapter_guid: &str,
    local: std::net::Ipv6Addr,
) -> Result<(), FixedIpv4ValidationError> {
    use windows_sys::Win32::Networking::WinSock::{IN6_ADDR, IN6_ADDR_0};

    if interface_index == 0 || expected_luid == 0 {
        return Err(FixedIpv4ValidationError::InterfaceUnavailable);
    }
    let mut interface = MIB_IF_ROW2 {
        InterfaceLuid: NET_LUID_LH {
            Value: expected_luid,
        },
        InterfaceIndex: interface_index,
        ..MIB_IF_ROW2::default()
    };
    // SAFETY: IP Helper writes only this stack-owned initialized structure;
    // no borrowed OS address or callback is retained after the call.
    let result = unsafe { GetIfEntry2(&raw mut interface) };
    if result != NO_ERROR {
        return Err(if result == ERROR_NOT_FOUND {
            FixedIpv4ValidationError::InterfaceUnavailable
        } else {
            FixedIpv4ValidationError::QueryFailed(result)
        });
    }
    if !matches_fixed_interface(
        &interface,
        interface.InterfaceIndex,
        expected_luid,
        expected_adapter_guid,
    ) || interface.OperStatus != 1
    {
        return Err(FixedIpv4ValidationError::InterfaceUnavailable);
    }
    let mut address = MIB_UNICASTIPADDRESS_ROW {
        InterfaceLuid: interface.InterfaceLuid,
        InterfaceIndex: interface_index,
        ..MIB_UNICASTIPADDRESS_ROW::default()
    };
    let mut native_address = SOCKADDR_IN6 {
        sin6_family: AF_INET6,
        ..SOCKADDR_IN6::default()
    };
    native_address.sin6_addr = IN6_ADDR {
        u: IN6_ADDR_0 {
            Byte: local.octets(),
        },
    };
    address.Address = SOCKADDR_INET {
        Ipv6: native_address,
    };
    // SAFETY: `address` is a stack-owned initialized `MIB_UNICASTIPADDRESS_ROW`.
    let result = unsafe { GetUnicastIpAddressEntry(&raw mut address) };
    if result != NO_ERROR {
        return Err(if result == ERROR_NOT_FOUND {
            FixedIpv4ValidationError::SourceAddressUnavailable
        } else {
            FixedIpv4ValidationError::QueryFailed(result)
        });
    }
    if !usable_fixed_address(&address, interface_index, expected_luid) {
        return Err(FixedIpv4ValidationError::SourceAddressUnavailable);
    }
    Ok(())
}

struct CallbackContext {
    notify: Box<dyn Fn(bool) + Send + Sync>,
}

struct Registration {
    handle: HANDLE,
    context: *mut CallbackContext,
}

// SAFETY: `handle` is an opaque Win32 IP Helper notification handle cancelled from any thread
// via `CancelMibChangeNotify2`, and `context` uniquely owns a `Send + Sync` `CallbackContext`
// freed only after `CancelMibChangeNotify2` synchronously drains callbacks.
unsafe impl Send for Registration {}

/// Owns all callback contexts until successful synchronous cancellation.
/// Cancellation occurs outside callbacks and waits for in-flight callbacks.
pub struct NativeWatcher {
    registrations: Mutex<Vec<Registration>>,
    #[cfg(test)]
    cancel_started: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    contexts_freed: std::sync::atomic::AtomicUsize,
}
impl NativeWatcher {
    /// Registers interface, unicast-address, and route change notifications.
    ///
    /// A failed registration returns its owner so incomplete cancellation stays
    /// visible to the host rather than disappearing into a local `Drop`.
    ///
    /// # Errors
    /// Returns `(win32_error_code, partial_owner)` if any notification registration fails.
    pub fn register(notify: impl Fn(bool) + Send + Sync + 'static) -> Result<Self, (u32, Self)> {
        Self::register_with_kind(move |_, initial| notify(initial))
    }

    fn register_with_kind(
        notify: impl Fn(u8, bool) + Send + Sync + 'static,
    ) -> Result<Self, (u32, Self)> {
        let notify = Arc::new(notify);
        let owner = Self {
            registrations: Mutex::new(Vec::new()),
            #[cfg(test)]
            cancel_started: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            contexts_freed: std::sync::atomic::AtomicUsize::new(0),
        };
        for kind in 0..3 {
            let notify = Arc::clone(&notify);
            let context = Box::into_raw(Box::new(CallbackContext {
                notify: Box::new(move |initial| notify(kind, initial)),
            }));
            let mut handle: HANDLE = null_mut();
            // SAFETY: `context` points to a uniquely owned heap `CallbackContext` kept live
            // until `CancelMibChangeNotify2` succeeds (or freed immediately below if registration
            // fails). Callback trampolines catch unwinds and never dereference OS rows.
            let result = unsafe {
                match kind {
                    0 => NotifyIpInterfaceChange(
                        AF_UNSPEC,
                        Some(interface_callback),
                        context.cast(),
                        true,
                        &raw mut handle,
                    ),
                    1 => NotifyUnicastIpAddressChange(
                        AF_UNSPEC,
                        Some(address_callback),
                        context.cast(),
                        true,
                        &raw mut handle,
                    ),
                    _ => NotifyRouteChange2(
                        AF_UNSPEC,
                        Some(route_callback),
                        context.cast(),
                        true,
                        &raw mut handle,
                    ),
                }
            };
            if result != NO_ERROR || handle.is_null() {
                // SAFETY: Registration failed (or returned null handle), so Windows holds no
                // active callback subscription referencing `context`.
                unsafe {
                    drop(Box::from_raw(context));
                }
                owner.stop();
                return Err((if result == NO_ERROR { ERROR_NOT_FOUND } else { result }, owner));
            }
            owner
                .registrations
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(Registration { handle, context });
        }
        Ok(owner)
    }

    pub fn stop(&self) {
        // Serialize cancellation and its completion against repeated stop calls.
        // Callback paths do not acquire this mutex.
        let mut pending = self
            .registrations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let registrations = std::mem::take(&mut *pending);
        for registration in registrations {
            #[cfg(test)]
            self.cancel_started
                .store(true, std::sync::atomic::Ordering::Release);
            // SAFETY: `registration.handle` is a live notification handle from `Notify*Change*`.
            let result = unsafe { CancelMibChangeNotify2(registration.handle) };
            if result == NO_ERROR {
                // SAFETY: `CancelMibChangeNotify2` synchronously drained all callbacks before
                // returning `NO_ERROR`, so `registration.context` is uniquely owned here.
                unsafe {
                    drop(Box::from_raw(registration.context));
                }
                #[cfg(test)]
                self.contexts_freed
                    .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            } else {
                // Retain the allocation if Windows did not confirm cancellation;
                // freeing it here could leave a callback with a dangling pointer.
                // The runtime notifier is fenced before stop, so it cannot publish.
                pending.push(registration);
            }
        }
    }

    #[must_use]
    pub fn remaining_registrations(&self) -> usize {
        self.registrations
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }
}

impl Drop for NativeWatcher {
    fn drop(&mut self) {
        self.stop();
    }
}

unsafe fn notify_context(context: *const c_void, notification_type: i32) {
    if context.is_null() {
        return;
    }
    // SAFETY: Caller (Windows IP Helper callback) supplies the live `CallbackContext` pointer
    // registered with `Notify*Change*`, kept alive until `CancelMibChangeNotify2` drains.
    let context = unsafe { &*context.cast::<CallbackContext>() };
    // Never unwind across the system ABI, including a user-supplied notifier.
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        (context.notify)(notification_type == MibInitialNotification);
    }));
}
unsafe extern "system" fn interface_callback(
    context: *const c_void,
    _: *const MIB_IPINTERFACE_ROW,
    kind: i32,
) {
    // SAFETY: Windows invokes this callback with our registered `CallbackContext` pointer.
    unsafe {
        notify_context(context, kind);
    }
}
unsafe extern "system" fn address_callback(
    context: *const c_void,
    _: *const MIB_UNICASTIPADDRESS_ROW,
    kind: i32,
) {
    // SAFETY: Windows invokes this callback with our registered `CallbackContext` pointer.
    unsafe {
        notify_context(context, kind);
    }
}
unsafe extern "system" fn route_callback(
    context: *const c_void,
    _: *const MIB_IPFORWARD_ROW2,
    kind: i32,
) {
    // SAFETY: Windows invokes this callback with our registered `CallbackContext` pointer.
    unsafe {
        notify_context(context, kind);
    }
}

/// Collects per-API inventory. This does not claim an atomic cross-API snapshot.
#[must_use]
pub fn collect_snapshot(epoch: u64, sequence: u64, timeout: Duration) -> Observation {
    let started = Instant::now();
    let mut scopes = match enumerate_adapter_scopes() {
        Ok(scopes) => scopes,
        Err(error) => [
            FactScope::Interface,
            FactScope::Address,
            FactScope::Resolver,
        ]
        .into_iter()
        .map(|scope| unknown_scope(scope, format!("GetAdaptersAddresses failed: {error}")))
        .collect(),
    };
    match enumerate_routes() {
        Ok(scope) => scopes.push(scope),
        Err(error) => scopes.push(unknown_scope(
            FactScope::Route,
            format!("GetIpForwardTable2 failed: {error}"),
        )),
    }
    if started.elapsed() > timeout {
        for scope in &mut scopes {
            if scope.completeness == Completeness::Complete {
                scope.completeness = Completeness::Partial;
            }
        }
    }
    Observation {
        epoch,
        sequence,
        scopes,
    }
}
fn unknown_scope(scope: FactScope, query_scope: String) -> ScopeSnapshot {
    ScopeSnapshot {
        scope,
        completeness: Completeness::Unknown,
        query_scope,
        facts: BTreeMap::new(),
    }
}

fn collect_adapter_unicast_and_dns_facts(
    row: &IP_ADAPTER_ADDRESSES_LH,
    interface_key: &str,
    if_index: u32,
    luid: u64,
    bounds: (usize, usize),
    addresses: &mut BTreeMap<String, BTreeMap<String, String>>,
    resolvers: &mut BTreeMap<String, BTreeMap<String, String>>,
) -> Result<(), String> {
    let (start, end) = bounds;
    let mut unicast = row.FirstUnicastAddress.cast_const();
    let mut unicast_count = 0usize;
    while !unicast.is_null() {
        unicast_count += 1;
        if unicast_count > 16384 {
            return Err("unicast linked-list safety cap exceeded".into());
        }
        // SAFETY: `storage` backing `[start, end)` is live and zero-initialized.
        let item = unsafe { checked_buf_read::<IP_ADAPTER_UNICAST_ADDRESS_LH>(unicast, start, end) }?;
        let address = address_from_socket_address(&item.Address, start, end);
        let key = format!(
            "{interface_key}:{}:p{}:s{}",
            address.address,
            item.OnLinkPrefixLength,
            address.scope_id.unwrap_or(0)
        );
        let mut fact = BTreeMap::new();
        fact.insert("if_index".into(), if_index.to_string());
        fact.insert("luid".into(), format!("{luid:016x}"));
        fact.insert("family".into(), address.family.to_string());
        fact.insert("address".into(), address.address);
        fact.insert("prefix_length".into(), item.OnLinkPrefixLength.to_string());
        fact.insert("scope_id".into(), address.scope_id.unwrap_or(0).to_string());
        fact.insert("prefix_origin".into(), item.PrefixOrigin.to_string());
        fact.insert("suffix_origin".into(), item.SuffixOrigin.to_string());
        fact.insert("dad_state".into(), item.DadState.to_string());
        // Retain validity without introducing per-second lifetime
        // countdowns into path identity or resolver generations.
        fact.insert(
            "valid_lifetime_nonzero".into(),
            (item.ValidLifetime != 0).to_string(),
        );
        addresses.insert(key, fact);
        unicast = item.Next.cast_const();
    }

    let mut dns = row.FirstDnsServerAddress.cast_const();
    let mut dns_count = 0usize;
    while !dns.is_null() {
        dns_count += 1;
        if dns_count > 4096 {
            return Err("DNS linked-list safety cap exceeded".into());
        }
        // SAFETY: `storage` backing `[start, end)` is live and zero-initialized.
        let item = unsafe { checked_buf_read::<IP_ADAPTER_DNS_SERVER_ADDRESS_XP>(dns, start, end) }?;
        let address = address_from_socket_address(&item.Address, start, end);
        let key = format!(
            "{interface_key}:{}:s{}",
            address.address,
            address.scope_id.unwrap_or(0)
        );
        let mut fact = BTreeMap::new();
        fact.insert("if_index".into(), if_index.to_string());
        fact.insert("luid".into(), format!("{luid:016x}"));
        fact.insert("family".into(), address.family.to_string());
        fact.insert("address".into(), address.address);
        fact.insert("scope_id".into(), address.scope_id.unwrap_or(0).to_string());
        resolvers.insert(key, fact);
        dns = item.Next.cast_const();
    }
    Ok(())
}

fn enumerate_adapter_scopes() -> Result<Vec<ScopeSnapshot>, String> {
    let flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_ALL_INTERFACES;
    let storage = fetch_adapters_addresses_buffer(flags)?;
    let mut interfaces = BTreeMap::new();
    let mut addresses = BTreeMap::new();
    let mut resolvers = BTreeMap::new();
    if !storage.is_empty() {
        let start = storage.as_ptr().addr();
        let end = start + storage.len() * size_of::<u64>();
        let mut adapter = storage.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let mut adapter_count = 0usize;
        while !adapter.is_null() {
            adapter_count += 1;
            if adapter_count > 4096 {
                return Err("adapter linked-list safety cap exceeded".into());
            }
            // SAFETY: `storage` backing `[start, end)` is live and zero-initialized.
            let row = unsafe { checked_buf_read::<IP_ADAPTER_ADDRESSES_LH>(adapter, start, end) }?;
            let luid = luid_value(row.Luid);
            // SAFETY: `Anonymous1.Anonymous.IfIndex` is the standard Windows SDK field
            // in the `IP_ADAPTER_ADDRESSES_LH` union populated by `GetAdaptersAddresses`.
            let if_index = unsafe { row.Anonymous1.Anonymous.IfIndex };
            let interface_key = format!("luid:{luid:016x}");
            let mut interface = BTreeMap::new();
            interface.insert("if_index".into(), if_index.to_string());
            interface.insert("ipv6_if_index".into(), row.Ipv6IfIndex.to_string());
            interface.insert("luid".into(), format!("{luid:016x}"));
            let mut guid = windows_sys::core::GUID::default();
            // SAFETY: `row.Luid` and `guid` are valid aligned pointers for this synchronous call.
            let guid_result =
                unsafe { ConvertInterfaceLuidToGuid(&raw const row.Luid, &raw mut guid) };
            if guid_result != NO_ERROR {
                return Err(format!("ConvertInterfaceLuidToGuid failed: {guid_result}"));
            }
            interface.insert("guid".into(), guid_text(&guid));
            interface.insert("if_type".into(), row.IfType.to_string());
            interface.insert("oper_status".into(), row.OperStatus.to_string());
            interface.insert("mtu".into(), row.Mtu.to_string());
            interface.insert("ipv4_metric".into(), row.Ipv4Metric.to_string());
            interface.insert("ipv6_metric".into(), row.Ipv6Metric.to_string());
            interface.insert(
                "transmit_link_speed".into(),
                row.TransmitLinkSpeed.to_string(),
            );
            interface.insert(
                "receive_link_speed".into(),
                row.ReceiveLinkSpeed.to_string(),
            );
            interfaces.insert(interface_key.clone(), interface);
            collect_adapter_unicast_and_dns_facts(
                &row,
                &interface_key,
                if_index,
                luid,
                (start, end),
                &mut addresses,
                &mut resolvers,
            )?;
            adapter = row.Next.cast_const();
        }
    }
    Ok(vec![
        ScopeSnapshot { scope: FactScope::Interface, completeness: Completeness::Complete, query_scope: "GetAdaptersAddresses(AF_UNSPEC, INCLUDE_PREFIX|INCLUDE_ALL_INTERFACES), interface inventory only".into(), facts: interfaces },
        ScopeSnapshot { scope: FactScope::Address, completeness: Completeness::Complete, query_scope: "GetAdaptersAddresses unicast addresses; validity boolean included, volatile lifetime countdowns excluded from normalized identity".into(), facts: addresses },
        ScopeSnapshot { scope: FactScope::Resolver, completeness: Completeness::Complete, query_scope: "per-adapter DNS server addresses from GetAdaptersAddresses only; not full dynamic resolver selection".into(), facts: resolvers },
    ])
}

struct MibTableGuard(*mut MIB_IPFORWARD_TABLE2);
impl Drop for MibTableGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` was allocated by `GetIpForwardTable2` and is uniquely owned here.
        unsafe {
            FreeMibTable(self.0.cast::<c_void>());
        }
    }
}

fn enumerate_routes() -> Result<ScopeSnapshot, String> {
    let mut table = null_mut();
    // SAFETY: `&raw mut table` is valid writable storage for `GetIpForwardTable2`.
    let code = unsafe { GetIpForwardTable2(AF_UNSPEC, &raw mut table) };
    if code != NO_ERROR {
        return Err(format!("Win32={code}"));
    }
    if table.is_null() {
        return Err("success with null route table".into());
    }
    let _guard = MibTableGuard(table);
    let mut facts = BTreeMap::new();
    // SAFETY: `table` is non-null, Windows-allocated `MIB_IPFORWARD_TABLE2`, kept live by `_guard`.
    let count = unsafe { (*table).NumEntries as usize };
    if count > 65_536 {
        return Err(format!("implausible route count {count}"));
    }
    // SAFETY: `GetIpForwardTable2` allocates `NumEntries` contiguous `MIB_IPFORWARD_ROW2` rows
    // at `Table` and `_guard` keeps the allocation live through this loop.
    let rows = unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), count) };
    for row in rows {
        let luid = luid_value(row.InterfaceLuid);
        let destination = address_from_sockaddr_inet(&row.DestinationPrefix.Prefix);
        let next_hop = address_from_sockaddr_inet(&row.NextHop);
        let key = format!(
            "luid:{luid:016x}:{}:p{}:s{}:nh{}:nhs{}:proto{}",
            destination.address,
            row.DestinationPrefix.PrefixLength,
            destination.scope_id.unwrap_or(0),
            next_hop.address,
            next_hop.scope_id.unwrap_or(0),
            row.Protocol
        );
        let mut fact = BTreeMap::new();
        fact.insert("if_index".into(), row.InterfaceIndex.to_string());
        fact.insert("luid".into(), format!("{luid:016x}"));
        fact.insert("destination".into(), destination.address);
        fact.insert(
            "destination_prefix_length".into(),
            row.DestinationPrefix.PrefixLength.to_string(),
        );
        fact.insert("next_hop".into(), next_hop.address);
        fact.insert(
            "next_hop_scope_id".into(),
            next_hop.scope_id.unwrap_or(0).to_string(),
        );
        fact.insert("metric".into(), row.Metric.to_string());
        fact.insert("protocol".into(), row.Protocol.to_string());
        fact.insert(
            "site_prefix_length".into(),
            row.SitePrefixLength.to_string(),
        );
        fact.insert("origin".into(), row.Origin.to_string());
        fact.insert("loopback".into(), row.Loopback.to_string());
        fact.insert(
            "autoconfigure_address".into(),
            row.AutoconfigureAddress.to_string(),
        );
        fact.insert("publish".into(), row.Publish.to_string());
        fact.insert("immortal".into(), row.Immortal.to_string());
        facts.insert(key, fact);
    }
    Ok(ScopeSnapshot {
        scope: FactScope::Route, completeness: Completeness::Complete,
        query_scope: "GetIpForwardTable2(AF_UNSPEC); route inventory only; volatile lifetime/age excluded; not destination-aware selection".into(), facts,
    })
}

fn address_from_socket_address(
    address: &SOCKET_ADDRESS,
    start: usize,
    end: usize,
) -> AddressFact {
    let ptr = address.lpSockaddr.cast_const();
    if ptr.is_null() {
        return AddressFact {
            family: 0,
            address: "null".into(),
            scope_id: None,
        };
    }
    let sa_len = usize::try_from(address.iSockaddrLength).unwrap_or(0);
    if sa_len < size_of::<u16>() || !in_buf(ptr.addr(), sa_len, start, end) {
        return AddressFact {
            family: 0,
            address: "unsupported".into(),
            scope_id: None,
        };
    }
    // SAFETY: `ptr` is non-null and verified to have at least `sa_len >= 2` readable bytes inside
    // `[start, end)`; `read_unaligned` handles arbitrary alignment safely.
    let family = unsafe { std::ptr::read_unaligned(ptr.cast::<u16>()) };
    match family {
        AF_INET if sa_len >= size_of::<SOCKADDR_IN>() => {
            // SAFETY: Verified `sa_len >= size_of::<SOCKADDR_IN>()` inside `[start, end)`;
            // `read_unaligned` avoids misaligned reference UB when `SOCKADDR` is 2-byte aligned.
            let ipv4 = unsafe { std::ptr::read_unaligned(ptr.cast::<SOCKADDR_IN>()) };
            // SAFETY: `S_un_b` reads the 4-byte IPv4 octets from initialized `IN_ADDR`.
            let octets = unsafe { ipv4.sin_addr.S_un.S_un_b };
            AddressFact {
                family: AF_INET,
                address: Ipv4Addr::new(octets.s_b1, octets.s_b2, octets.s_b3, octets.s_b4)
                    .to_string(),
                scope_id: None,
            }
        }
        AF_INET6 if sa_len >= size_of::<SOCKADDR_IN6>() => {
            // SAFETY: Verified `sa_len >= size_of::<SOCKADDR_IN6>()` inside `[start, end)`;
            // `read_unaligned` avoids misaligned reference UB when `SOCKADDR` is 2-byte aligned.
            let ipv6 = unsafe { std::ptr::read_unaligned(ptr.cast::<SOCKADDR_IN6>()) };
            // SAFETY: `sin6_addr.u.Byte` and `Anonymous.sin6_scope_id` are valid initialized union views.
            let (bytes, scope_id) =
                unsafe { (ipv6.sin6_addr.u.Byte, ipv6.Anonymous.sin6_scope_id) };
            AddressFact {
                family: AF_INET6,
                address: Ipv6Addr::from(bytes).to_string(),
                scope_id: Some(scope_id),
            }
        }
        other => AddressFact {
            family: other,
            address: "unsupported".into(),
            scope_id: None,
        },
    }
}

fn address_from_sockaddr_inet(address: &SOCKADDR_INET) -> AddressFact {
    // SAFETY: `si_family` discriminates the active union member of `SOCKADDR_INET`.
    let family = unsafe { address.si_family };
    match family {
        AF_INET => {
            // SAFETY: `si_family == AF_INET` selects `address.Ipv4`.
            let octets = unsafe { address.Ipv4.sin_addr.S_un.S_un_b };
            AddressFact {
                family: AF_INET,
                address: Ipv4Addr::new(octets.s_b1, octets.s_b2, octets.s_b3, octets.s_b4)
                    .to_string(),
                scope_id: None,
            }
        }
        AF_INET6 => {
            // SAFETY: `si_family == AF_INET6` selects `address.Ipv6`.
            let (octets, scope_id) = unsafe {
                let ipv6 = address.Ipv6;
                (ipv6.sin6_addr.u.Byte, ipv6.Anonymous.sin6_scope_id)
            };
            AddressFact {
                family: AF_INET6,
                address: Ipv6Addr::from(octets).to_string(),
                scope_id: Some(scope_id),
            }
        }
        other => AddressFact {
            family: other,
            address: "unspecified".into(),
            scope_id: None,
        },
    }
}

pub(super) fn ip_from_socket_address(address: &SOCKET_ADDRESS, start: usize, end: usize) -> Option<IpAddr> {
    let ptr = address.lpSockaddr.cast_const();
    if ptr.is_null() {
        return None;
    }
    let sa_len = usize::try_from(address.iSockaddrLength).unwrap_or(0);
    if sa_len < size_of::<u16>() || !in_buf(ptr.addr(), sa_len, start, end) {
        return None;
    }
    // SAFETY: `ptr` has at least `sa_len >= 2` readable bytes inside `[start, end)`.
    let family = unsafe { std::ptr::read_unaligned(ptr.cast::<u16>()) };
    match family {
        AF_INET if sa_len >= size_of::<SOCKADDR_IN>() => {
            // SAFETY: Verified `sa_len >= size_of::<SOCKADDR_IN>()` inside `[start, end)`.
            let ipv4 = unsafe { std::ptr::read_unaligned(ptr.cast::<SOCKADDR_IN>()) };
            // SAFETY: `S_un_b` reads the 4-byte IPv4 octets from initialized `IN_ADDR`.
            let octets = unsafe { ipv4.sin_addr.S_un.S_un_b };
            Some(IpAddr::V4(Ipv4Addr::new(
                octets.s_b1,
                octets.s_b2,
                octets.s_b3,
                octets.s_b4,
            )))
        }
        AF_INET6 if sa_len >= size_of::<SOCKADDR_IN6>() => {
            // SAFETY: Verified `sa_len >= size_of::<SOCKADDR_IN6>()` inside `[start, end)`.
            let ipv6 = unsafe { std::ptr::read_unaligned(ptr.cast::<SOCKADDR_IN6>()) };
            // SAFETY: `sin6_addr.u.Byte` reads the 16-byte IPv6 octets.
            let bytes = unsafe { ipv6.sin6_addr.u.Byte };
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

pub(super) fn cstr_lossy_bounded(ptr: *const u8, start: usize, end: usize) -> String {
    if ptr.is_null() || !in_buf(ptr.addr(), 1, start, end) {
        return String::new();
    }
    let max_len = (end - ptr.addr()).min(4096);
    // SAFETY: `ptr` is verified inside `[start, end)` with at least `max_len` initialized bytes.
    let raw = unsafe { std::slice::from_raw_parts(ptr, max_len) };
    let len = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(raw.get(..len).unwrap_or_default()).into_owned()
}

pub(super) fn wstr_lossy_bounded(ptr: *const u16, start: usize, end: usize) -> String {
    if ptr.is_null() || !ptr.is_aligned() || !in_buf(ptr.addr(), size_of::<u16>(), start, end) {
        return String::new();
    }
    let max_units = ((end - ptr.addr()) / size_of::<u16>()).min(4096);
    // SAFETY: `ptr` is non-null, aligned for `u16`, and verified to have `max_units`
    // initialized `u16` elements within `[start, end)`.
    let raw = unsafe { std::slice::from_raw_parts(ptr, max_units) };
    let len = raw.iter().position(|&u| u == 0).unwrap_or(raw.len());
    String::from_utf16_lossy(raw.get(..len).unwrap_or_default())
}

fn collect_default_route_luids() -> Result<(BTreeSet<u64>, BTreeSet<u64>), String> {
    let mut default_v4 = BTreeSet::new();
    let mut default_v6 = BTreeSet::new();
    let mut table = null_mut();
    // SAFETY: `&raw mut table` is valid writable storage for `GetIpForwardTable2`.
    let route_code = unsafe { GetIpForwardTable2(AF_UNSPEC, &raw mut table) };
    if route_code == NO_ERROR && !table.is_null() {
        let _guard = MibTableGuard(table);
        // SAFETY: `table` is non-null and kept live by `_guard`.
        let count = unsafe { (*table).NumEntries as usize };
        if count > 65_536 {
            return Err(format!("implausible route count {count}"));
        }
        // SAFETY: `GetIpForwardTable2` allocates `count` contiguous rows at `Table`.
        let rows = unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), count) };
        for row in rows {
            if row.DestinationPrefix.PrefixLength == 0 {
                let luid = luid_value(row.InterfaceLuid);
                // SAFETY: `si_family` is always valid to read in `SOCKADDR_INET`.
                match unsafe { row.DestinationPrefix.Prefix.si_family } {
                    AF_INET => {
                        default_v4.insert(luid);
                    }
                    AF_INET6 => {
                        default_v6.insert(luid);
                    }
                    _ => {}
                }
            }
        }
    }
    Ok((default_v4, default_v6))
}

struct AdapterAddressList {
    unicast_v4: Vec<Ipv4Addr>,
    unicast_v6: Vec<Ipv6Addr>,
    dns_servers: Vec<IpAddr>,
}

fn collect_adapter_ips_and_dns(
    row: &IP_ADAPTER_ADDRESSES_LH,
    start: usize,
    end: usize,
) -> Result<AdapterAddressList, String> {
    let mut dns_servers = Vec::new();
    let mut dns = row.FirstDnsServerAddress.cast_const();
    let mut dns_count = 0usize;
    while !dns.is_null() {
        dns_count += 1;
        if dns_count > 4096 {
            return Err("DNS linked-list safety cap exceeded".into());
        }
        // SAFETY: `storage` backing `[start, end)` is live and zero-initialized.
        let item = unsafe { checked_buf_read::<IP_ADAPTER_DNS_SERVER_ADDRESS_XP>(dns, start, end) }?;
        if let Some(ip) = ip_from_socket_address(&item.Address, start, end) {
            dns_servers.push(ip);
        }
        dns = item.Next.cast_const();
    }
    let mut unicast_v4 = Vec::new();
    let mut unicast_v6 = Vec::new();
    let mut unicast = row.FirstUnicastAddress.cast_const();
    let mut unicast_count = 0usize;
    while !unicast.is_null() {
        unicast_count += 1;
        if unicast_count > 4096 {
            return Err("unicast linked-list safety cap exceeded".into());
        }
        // SAFETY: `storage` backing `[start, end)` is live and zero-initialized.
        let item = unsafe { checked_buf_read::<IP_ADAPTER_UNICAST_ADDRESS_LH>(unicast, start, end) }?;
        match ip_from_socket_address(&item.Address, start, end) {
            Some(IpAddr::V4(v4)) => unicast_v4.push(v4),
            Some(IpAddr::V6(v6))
                if !v6.is_unspecified() && !v6.is_multicast() && !v6.is_unicast_link_local() =>
            {
                unicast_v6.push(v6);
            }
            _ => {}
        }
        unicast = item.Next.cast_const();
    }
    Ok(AdapterAddressList {
        unicast_v4,
        unicast_v6,
        dns_servers,
    })
}

/// Performs a read-only OS query of adapters, default routes, and configured DNS servers.
/// Never alters adapter settings, routes, DHCP leases, or firewall rules.
///
/// # Errors
/// Returns an error if the Win32 enumeration APIs fail or exceed safety caps.
pub fn query_adapter_dns_info() -> Result<Vec<crate::AdapterDnsInfo>, String> {
    let (default_v4, default_v6) = collect_default_route_luids()?;
    let flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_ALL_INTERFACES;
    let storage = fetch_adapters_addresses_buffer(flags)?;
    let mut out = Vec::new();
    if storage.is_empty() {
        return Ok(out);
    }
    let start = storage.as_ptr().addr();
    let end = start + storage.len() * size_of::<u64>();
    let mut adapter = storage.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    let mut adapter_count = 0usize;
    while !adapter.is_null() {
        adapter_count += 1;
        if adapter_count > 4096 {
            return Err("adapter linked-list safety cap exceeded".into());
        }
        // SAFETY: `storage` backing `[start, end)` is live and zero-initialized.
        let row = unsafe { checked_buf_read::<IP_ADAPTER_ADDRESSES_LH>(adapter, start, end) }?;
        let luid = luid_value(row.Luid);
        let AdapterAddressList {
            unicast_v4,
            unicast_v6,
            dns_servers,
        } = collect_adapter_ips_and_dns(&row, start, end)?;
        let name = cstr_lossy_bounded(row.AdapterName, start, end);
        let friendly_name = wstr_lossy_bounded(row.FriendlyName, start, end);
        let description = wstr_lossy_bounded(row.Description, start, end);
        let is_tunnel = row.IfType == 53
            || row.IfType == 131
            || name.starts_with("WeneedTcp-")
            || friendly_name.starts_with("WeneedTcp-")
            || description.to_ascii_lowercase().contains("wintun");
        // SAFETY: `Anonymous1.Anonymous.IfIndex` is populated by `GetAdaptersAddresses`.
        let if_index = unsafe { row.Anonymous1.Anonymous.IfIndex };
        out.push(crate::AdapterDnsInfo {
            name,
            friendly_name,
            if_index,
            ipv6_if_index: row.Ipv6IfIndex,
            luid,
            is_up: row.OperStatus == 1,
            is_loopback: row.IfType == 24,
            is_tunnel,
            ipv4_addresses: unicast_v4,
            ipv6_addresses: unicast_v6,
            dns_servers,
            has_default_route_v4: default_v4.contains(&luid),
            has_default_route_v6: default_v6.contains(&luid),
            ipv4_metric: row.Ipv4Metric,
            ipv6_metric: row.Ipv6Metric,
            if_type: row.IfType,
        });
        adapter = row.Next.cast_const();
    }
    Ok(out)
}

pub(super) const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
pub(super) const TOKEN_QUERY_ACCESS: u32 = 0x0008;
pub(super) const TOKEN_USER_INFO_CLASS: u32 = 1;

#[link(name = "kernel32")]
unsafe extern "system" {
    pub(super) fn OpenProcess(
        dw_desired_access: u32,
        b_inherit_handle: i32,
        dw_process_id: u32,
    ) -> HANDLE;
    pub(super) fn CloseHandle(h_object: HANDLE) -> i32;
    pub(super) fn QueryFullProcessImageNameW(
        h_process: HANDLE,
        dw_flags: u32,
        lp_exe_name: *mut u16,
        lpdw_size: *mut u32,
    ) -> i32;
    pub(super) fn GetLastError() -> u32;
    pub(super) fn CreateEventW(
        lp_event_attributes: *const c_void,
        b_manual_reset: i32,
        b_initial_state: i32,
        lp_name: *const u16,
    ) -> HANDLE;
    pub(super) fn WaitForSingleObject(h_handle: HANDLE, dw_milliseconds: u32) -> u32;
    fn CancelIoEx(
        h_file: HANDLE,
        lp_overlapped: *mut socket_tuning::WinOverlapped,
    ) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    pub(super) fn OpenProcessToken(
        process_handle: HANDLE,
        desired_access: u32,
        token_handle: *mut HANDLE,
    ) -> i32;
    pub(super) fn GetTokenInformation(
        token_handle: HANDLE,
        token_information_class: u32,
        token_information: *mut c_void,
        token_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
    pub(super) fn LookupAccountSidW(
        lp_system_name: *const u16,
        sid: *const c_void,
        name: *mut u16,
        cch_name: *mut u32,
        referenced_domain_name: *mut u16,
        cch_referenced_domain_name: *mut u32,
        pe_use: *mut u32,
    ) -> i32;
}

pub(super) struct OwnedWinHandle(HANDLE);

impl OwnedWinHandle {
    pub(super) fn new(raw: HANDLE) -> Option<Self> {
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(raw))
        }
    }

    pub(super) fn as_raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedWinHandle {
    fn drop(&mut self) {
        // SAFETY: `self.0` is an owned non-null, non-INVALID_HANDLE_VALUE Win32 handle
        // closed exactly once when `OwnedWinHandle` is dropped.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}
