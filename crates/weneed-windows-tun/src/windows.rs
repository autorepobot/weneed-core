// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use crate::{
    AdapterGuid, AdapterIdentity, CloseVerification, CreateOptions, CreationReceipt, invalid,
    verify_adapter_closed,
};
use std::cell::Cell;
use std::ffi::c_void;
use std::io;
use std::marker::PhantomData;
use std::mem::{align_of, size_of};
use std::os::windows::io::RawSocket;
use std::path::{Path, PathBuf};
use std::ptr::{NonNull, null, null_mut};
use std::sync::{Arc, Mutex};
use windows_sys::Win32::Foundation::{
    ERROR_BUFFER_OVERFLOW, ERROR_NO_MORE_ITEMS, ERROR_NOT_FOUND, FreeLibrary, HMODULE, NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToGuid, ConvertInterfaceLuidToIndex, GAA_FLAG_INCLUDE_ALL_INTERFACES,
    GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    AF_UNSPEC, IP_UNICAST_IF, IPPROTO_IP, SOCKET_ERROR, WSAGetLastError, setsockopt,
};
use windows_sys::Win32::System::LibraryLoader::{
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_PIN, GetModuleHandleExW,
    GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::core::GUID;

type CreateAdapter = unsafe extern "system" fn(*const u16, *const u16, *const GUID) -> *mut c_void;
type OpenAdapter = unsafe extern "system" fn(*const u16) -> *mut c_void;
type CloseAdapter = unsafe extern "system" fn(*mut c_void);
type GetAdapterLuid = unsafe extern "system" fn(*mut c_void, *mut NET_LUID_LH);
type StartSession = unsafe extern "system" fn(*mut c_void, u32) -> *mut c_void;
type EndSession = unsafe extern "system" fn(*mut c_void);
type ReceivePacket = unsafe extern "system" fn(*mut c_void, *mut u32) -> *mut u8;
type ReleaseReceivePacket = unsafe extern "system" fn(*mut c_void, *const u8);
type AllocateSendPacket = unsafe extern "system" fn(*mut c_void, u32) -> *mut u8;
type SendPacket = unsafe extern "system" fn(*mut c_void, *const u8);

#[derive(Default)]
struct LibraryPath {
    path: Option<PathBuf>,
}
impl LibraryPath {
    fn accepts(&self, path: &Path) -> io::Result<()> {
        if self.path.as_deref().is_some_and(|pinned| pinned != path) {
            return Err(invalid(
                "this process already pinned another canonical Wintun DLL path",
            ));
        }
        Ok(())
    }
    fn record_success(&mut self, path: PathBuf) {
        self.path = Some(path);
    }
}
// No native pointer or mutable API table is shared. This only serializes the
// first successful canonical path and pins at most one DLL image per process.
static PINNED_LIBRARY_PATH: Mutex<LibraryPath> = Mutex::new(LibraryPath { path: None });

struct Api {
    module: HMODULE,
    create_adapter: CreateAdapter,
    open_adapter: OpenAdapter,
    close_adapter: CloseAdapter,
    get_adapter_luid: GetAdapterLuid,
    start_session: StartSession,
    end_session: EndSession,
    receive_packet: ReceivePacket,
    release_receive_packet: ReleaseReceivePacket,
    allocate_send_packet: AllocateSendPacket,
    send_packet: SendPacket,
}

fn wide_nul_checked(text: &str, label: &'static str) -> io::Result<Vec<u16>> {
    if text.as_bytes().contains(&0) {
        return Err(invalid(label));
    }
    Ok(text.encode_utf16().chain(Some(0)).collect())
}

struct ModuleGuard(Option<HMODULE>);

impl ModuleGuard {
    fn into_raw(mut self) -> HMODULE {
        self.0.take().unwrap_or(null_mut())
    }
}

impl Drop for ModuleGuard {
    fn drop(&mut self) {
        if let Some(module) = self.0.take() {
            // SAFETY: `module` is an owned `LoadLibraryExW` handle not yet transferred to `Api`.
            unsafe {
                FreeLibrary(module);
            }
        }
    }
}

impl Api {
    fn load(path: &Path) -> io::Result<Self> {
        use std::os::windows::ffi::OsStrExt;
        if !path.is_absolute() {
            return Err(invalid("Wintun DLL path must be absolute"));
        }
        let path = path.canonicalize()?;
        if !path.is_file() {
            return Err(invalid("Wintun DLL path must be a regular file"));
        }
        let mut registration = PINNED_LIBRARY_PATH
            .lock()
            .map_err(|_| io::Error::other("Wintun DLL registration lock poisoned"))?;
        registration.accepts(&path)?;
        let raw_wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if raw_wide.contains(&0) {
            return Err(invalid("Wintun DLL path contains interior NUL"));
        }
        let wide: Vec<u16> = raw_wide.into_iter().chain(Some(0)).collect();
        // SAFETY: the terminated path lives for this call; dependency lookup is
        // restricted to this DLL's directory and System32. The caller supplies
        // the official signed Wintun DLL, never a PATH or current-directory name.
        let module = unsafe {
            LoadLibraryExW(
                wide.as_ptr(),
                null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            return Err(io::Error::last_os_error());
        }
        let module_guard = ModuleGuard(Some(module));
        macro_rules! symbol {
            ($name:literal, $ty:ty) => {{
                // SAFETY: `module` is live (owned by `module_guard`) and the symbol name is NUL-terminated.
                let value = unsafe { GetProcAddress(module, concat!($name, "\0").as_ptr()) }
                    .ok_or_else(io::Error::last_os_error)?;
                // SAFETY: `$name` has the exact documented Wintun `extern "system"` ABI `$ty`,
                // and `module` stays loaded (and process-pinned) for the lifetime of the function pointer.
                unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(value) }
            }};
        }
        let api = Self {
            create_adapter: symbol!("WintunCreateAdapter", CreateAdapter),
            open_adapter: symbol!("WintunOpenAdapter", OpenAdapter),
            close_adapter: symbol!("WintunCloseAdapter", CloseAdapter),
            get_adapter_luid: symbol!("WintunGetAdapterLUID", GetAdapterLuid),
            start_session: symbol!("WintunStartSession", StartSession),
            end_session: symbol!("WintunEndSession", EndSession),
            receive_packet: symbol!("WintunReceivePacket", ReceivePacket),
            release_receive_packet: symbol!("WintunReleaseReceivePacket", ReleaseReceivePacket),
            allocate_send_packet: symbol!("WintunAllocateSendPacket", AllocateSendPacket),
            send_packet: symbol!("WintunSendPacket", SendPacket),
            module: module_guard.into_raw(),
        };
        if registration.path.is_none() {
            let mut pinned = null_mut();
            // SAFETY: FROM_ADDRESS treats this live module base as an address,
            // not a string. PIN keeps code and its private heap alive until
            // process exit, including Wintun's asynchronous orphan callbacks.
            let success = unsafe {
                GetModuleHandleExW(
                    GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                    api.module.cast_const().cast::<u16>(),
                    &raw mut pinned,
                )
            };
            if success == 0 {
                return Err(io::Error::last_os_error());
            }
            if pinned != api.module {
                return Err(io::Error::other("Wintun pinned module identity differs"));
            }
            registration.record_success(path);
        }
        Ok(api)
    }
}

impl Drop for Api {
    fn drop(&mut self) {
        // SAFETY: balance exactly this Api's LoadLibrary reference. Every
        // successfully returned Api is process-pinned: CloseAdapter can queue
        // orphan work which has no public join and must outlive Session drop.
        unsafe {
            FreeLibrary(self.module);
        }
    }
}

struct AdapterOwnership {
    api: Api,
    adapter: NonNull<c_void>,
}
// SAFETY: the immutable API table is process-pinned and every `AdapterOwnership` owns a
// distinct Wintun adapter handle safe to transfer across threads.
unsafe impl Send for AdapterOwnership {}
// SAFETY: `AdapterOwnership` provides read-only access to the immutable function table and
// adapter handle; `Arc` runs `Drop` (`WintunCloseAdapter`) only after the final owner releases it.
unsafe impl Sync for AdapterOwnership {}
impl Drop for AdapterOwnership {
    fn drop(&mut self) {
        // SAFETY: the final Arc uniquely owns the adapter handle, and all rings
        // referencing this ownership ended before releasing their Arc.
        unsafe { (self.api.close_adapter)(self.adapter.as_ptr()) };
    }
}

/// One uniquely created adapter and session. Moveable to its owner thread, never shared.
///
/// Reads copy and release the driver buffer immediately. Writes allocate, copy and
/// submit in one call. No borrowed driver memory escapes, and ring-full is reported
/// as `WouldBlock`. The owner can therefore stop without an uninterruptible read.
pub struct Session {
    owner: Option<Arc<AdapterOwnership>>,
    ring: Option<NonNull<c_void>>,
    receipt: CreationReceipt,
    not_sync: PhantomData<Cell<()>>,
}

// SAFETY: unique ownership moves the whole session to another thread. Wintun
// packet operations are thread-safe and no borrowed buffers or event handles escape.
unsafe impl Send for Session {}

impl Session {
    /// Create a fresh adapter, refusing any existing name or GUID.
    ///
    /// **This changes network device state and may install/load the shared driver.**
    /// Upstream create can upgrade the shared driver and temporarily disable its
    /// existing adapters; close can queue global orphan-device cleanup. Preflight
    /// must account for those effects, not merely the requested adapter identity.
    /// The caller must obtain the user's network-operation approval first. Only an
    /// official, signed Wintun DLL is supported. No existing adapter can be opened.
    ///
    /// # Errors
    /// Returns validation, identity collision, DLL, device, or session errors.
    pub fn create(dll: &Path, options: CreateOptions) -> io::Result<Self> {
        options.validate()?;
        Self::create_inner(dll, options)
    }

    /// Create a fresh adapter using a custom validated interface name.
    ///
    /// # Errors
    /// Returns validation, identity collision, DLL, device, or session errors.
    pub fn create_named(dll: &Path, options: CreateOptions) -> io::Result<Self> {
        options.validate_named()?;
        Self::create_inner(dll, options)
    }

    fn create_inner(dll: &Path, options: CreateOptions) -> io::Result<Self> {
        let before = adapter_snapshot()?;
        if before
            .iter()
            .any(|item| item.name.eq_ignore_ascii_case(&options.name) || item.guid == options.guid)
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "requested TUN identity already exists",
            ));
        }
        let api = Api::load(dll)?;
        let name = wide_nul_checked(&options.name, "adapter name contains interior NUL")?;
        let kind: Vec<u16> = "WeneedTcp".encode_utf16().chain(Some(0)).collect();
        let guid = native_guid(options.guid);
        // SAFETY: strings and GUID stay live for this fresh-adapter creation call.
        let adapter = NonNull::new(unsafe {
            (api.create_adapter)(name.as_ptr(), kind.as_ptr(), &raw const guid)
        })
        .ok_or_else(io::Error::last_os_error)?;
        // Immediately bind RAII ownership so any subsequent verification/start failure or unwind
        // closes the created adapter handle automatically.
        let owner = AdapterOwnership { api, adapter };
        let mut luid = NET_LUID_LH { Value: 0 };
        // SAFETY: `owner.adapter` is live and `luid` is valid writable storage.
        unsafe {
            (owner.api.get_adapter_luid)(owner.adapter.as_ptr(), &raw mut luid);
        }
        let mut actual_guid = GUID::from_u128(0);
        let mut index = 0;
        // SAFETY: `luid` was populated by `WintunGetAdapterLUID` and `actual_guid` is writable.
        let identity_result =
            unsafe { ConvertInterfaceLuidToGuid(&raw const luid, &raw mut actual_guid) };
        // SAFETY: `luid` is valid and `index` is writable.
        let index_result = unsafe { ConvertInterfaceLuidToIndex(&raw const luid, &raw mut index) };
        if identity_result != NO_ERROR
            || index_result != NO_ERROR
            || portable_guid(actual_guid) != options.guid
            || index == 0
        {
            return Err(io::Error::other(
                "created adapter identity verification failed",
            ));
        }
        // SAFETY: `owner.adapter` is live and `ring_capacity` passed power-of-two bounds validation.
        let session = NonNull::new(unsafe {
            (owner.api.start_session)(owner.adapter.as_ptr(), options.ring_capacity)
        })
        .ok_or_else(io::Error::last_os_error)?;
        // SAFETY: `NET_LUID_LH` is a 64-bit union whose `Value` field is valid for all initialized LUIDs.
        let luid_value = unsafe { luid.Value };
        Ok(Self {
            owner: Some(Arc::new(owner)),
            ring: Some(session),
            receipt: CreationReceipt {
                name: options.name,
                guid: options.guid,
                luid: luid_value,
                interface_index: index,
                mtu: options.mtu,
                ring_capacity: options.ring_capacity,
            },
            not_sync: PhantomData,
        })
    }

    /// Return the exact identity owned by this handle, even after close.
    #[must_use]
    pub const fn receipt(&self) -> &CreationReceipt {
        &self.receipt
    }

    /// Retain the original creation handle until configuration recovery ends.
    /// Closing the packet session then ends its ring while this hold keeps the
    /// adapter alive. Closing a hold early remains safe while a session owns it.
    ///
    /// # Errors
    /// Returns `NotConnected` after this session has closed.
    pub fn hold_adapter(&self) -> io::Result<AdapterHold> {
        Ok(AdapterHold {
            owner: Some(Arc::clone(self.owner.as_ref().ok_or_else(closed)?)),
        })
    }

    /// Receive one owned packet, or `None` when the ring is empty.
    ///
    /// # Errors
    /// Returns `NotConnected` after close or the driver error. Oversize packets are
    /// released and reported as `InvalidData`; every nonnull receive is released.
    pub fn try_receive(&mut self) -> io::Result<Option<Vec<u8>>> {
        struct ReceivePacketGuard<'a> {
            release: ReleaseReceivePacket,
            session: NonNull<c_void>,
            packet: *const u8,
            _api: PhantomData<&'a Api>,
        }
        impl Drop for ReceivePacketGuard<'_> {
            fn drop(&mut self) {
                // SAFETY: `self.session` and `self.packet` are live from `WintunReceivePacket`
                // and released exactly once even if `to_vec()` unwinds.
                unsafe {
                    (self.release)(self.session.as_ptr(), self.packet);
                }
            }
        }

        let session = self.ring.ok_or_else(closed)?;
        let api = &self.owner.as_ref().ok_or_else(closed)?.api;
        let mut size = 0u32;
        // SAFETY: `session` is an active Wintun ring handle owned by `self` and `size` is writable.
        let packet = unsafe { (api.receive_packet)(session.as_ptr(), &raw mut size) };
        if packet.is_null() {
            let error = io::Error::last_os_error();
            return if error.raw_os_error() == Some(ERROR_NO_MORE_ITEMS.cast_signed()) {
                Ok(None)
            } else {
                Err(error)
            };
        }
        let _packet_guard = ReceivePacketGuard {
            release: api.release_receive_packet,
            session,
            packet,
            _api: PhantomData,
        };
        let packet_len = usize::try_from(size)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "received packet length overflow"))?;
        if packet_len == 0 || packet_len > self.receipt.mtu {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "received packet violates configured MTU",
            ));
        }
        // SAFETY: Wintun provides `packet_len` readable bytes until `_packet_guard` releases it.
        Ok(Some(
            unsafe { std::slice::from_raw_parts(packet, packet_len) }.to_vec(),
        ))
    }

    /// Submit one complete IP packet, bounded by the configured MTU.
    ///
    /// # Errors
    /// Returns `WouldBlock` when the ring is full, `InvalidInput` for bad length,
    /// `NotConnected` after close, or the driver failure.
    pub fn try_send(&mut self, packet: &[u8]) -> io::Result<()> {
        self.try_send_parts(&[packet])
    }

    /// Submit one complete IP packet split across `parts` slices directly into a
    /// single Wintun transmit ring slot without an intermediate heap concatenation.
    ///
    /// # Errors
    /// Returns `WouldBlock` when the ring is full, `InvalidInput` for bad length
    /// or overflow, `NotConnected` after close, or the driver failure.
    pub fn try_send_parts(&mut self, parts: &[&[u8]]) -> io::Result<()> {
        let session = self.ring.ok_or_else(closed)?;
        let api = &self.owner.as_ref().ok_or_else(closed)?.api;
        let size = checked_parts_total(parts, self.receipt.mtu)?;
        // SAFETY: `session` is an active Wintun ring handle and `1 <= size <= mtu`.
        let output = unsafe { (api.allocate_send_packet)(session.as_ptr(), size) };
        if output.is_null() {
            let error = io::Error::last_os_error();
            return Err(
                if error.raw_os_error() == Some(ERROR_BUFFER_OVERFLOW.cast_signed()) {
                    io::Error::new(io::ErrorKind::WouldBlock, "Wintun transmit ring full")
                } else {
                    error
                },
            );
        }
        // SAFETY: `output` is a valid Wintun ring allocation of `total` bytes
        // (`sum(slice.len()) == total`), and driver memory cannot alias any input slice.
        unsafe {
            let mut offset = 0usize;
            for slice in parts {
                if !slice.is_empty() {
                    std::ptr::copy_nonoverlapping(
                        slice.as_ptr(),
                        output.add(offset),
                        slice.len(),
                    );
                    offset += slice.len();
                }
            }
            (api.send_packet)(session.as_ptr(), output);
        }
        Ok(())
    }

    /// End the owned session, then close only the adapter this call created.
    ///
    /// Idempotent. Wintun close has no error result; verify adapter disappearance
    /// independently against `receipt()` after close. This wrapper never requests
    /// driver deletion, but upstream close may queue global orphan-device cleanup.
    pub fn close(&mut self) {
        if let Some(session) = self.ring.take()
            && let Some(owner) = &self.owner
        {
            // SAFETY: `session` is uniquely owned by `self` and ended at most once (`Option::take`).
            unsafe { (owner.api.end_session)(session.as_ptr()) };
        }
        self.owner = None;
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.close();
    }
}
/// An owned adapter reference retained by the lifecycle controller. A hold from
/// `Session::hold_adapter` retains that session's original creation handle.
pub struct AdapterHold {
    owner: Option<Arc<AdapterOwnership>>,
}
impl AdapterHold {
    /// Whether this hold still retains its adapter ownership reference.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.owner.is_some()
    }
    /// Open one additional handle only after the current adapter matches the
    /// creation GUID, name, LUID and index.
    ///
    /// # Errors
    /// Returns inventory, identity, DLL, or adapter-open failures.
    pub fn open(dll: &Path, receipt: &CreationReceipt) -> io::Result<Self> {
        let current = adapter_snapshot()?;
        if !current.iter().any(|item| {
            item.guid == receipt.guid
                && item.name == receipt.name
                && item.luid == receipt.luid
                && item.interface_index == receipt.interface_index
        }) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "adapter hold requires the exact live creation identity",
            ));
        }
        let api = Api::load(dll)?;
        let name = wide_nul_checked(&receipt.name, "adapter receipt name contains interior NUL")?;
        // SAFETY: name is terminated and live. No session is started by this hold.
        let adapter = NonNull::new(unsafe { (api.open_adapter)(name.as_ptr()) })
            .ok_or_else(io::Error::last_os_error)?;
        let owner = AdapterOwnership { api, adapter };
        let mut luid = NET_LUID_LH { Value: 0 };
        // SAFETY: `owner.adapter` remains live until `owner` drops.
        unsafe { (owner.api.get_adapter_luid)(owner.adapter.as_ptr(), &raw mut luid) };
        // SAFETY: `NET_LUID_LH.Value` is valid for every initialized LUID.
        if unsafe { luid.Value } != receipt.luid {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "adapter hold LUID differs from creation",
            ));
        }
        Ok(Self {
            owner: Some(Arc::new(owner)),
        })
    }
    /// Close only this additional handle. Idempotent.
    pub fn close(&mut self) {
        self.owner = None;
    }
}
impl Drop for AdapterHold {
    fn drop(&mut self) {
        self.close();
    }
}

/// Close an adapter left by a dead instance after exact GUID, name, LUID and
/// index verification. No session is started and the shared driver is never deleted.
/// If another handle still owns the adapter, close verification remains pending.
///
/// # Errors
/// Returns inventory, identity, DLL, or adapter-open failures.
pub fn close_recovered_adapter(
    dll: &Path,
    receipt: &CreationReceipt,
    before: &[AdapterIdentity],
) -> io::Result<CloseVerification> {
    let current = adapter_snapshot()?;
    let matching: Vec<_> = current
        .iter()
        .filter(|item| item.guid == receipt.guid || item.name.eq_ignore_ascii_case(&receipt.name))
        .collect();
    if matching.is_empty() {
        return Ok(verify_adapter_closed(receipt, before));
    }
    let [single] = matching.as_slice() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "recovered adapter identity is ambiguous or changed",
        ));
    };
    if single.guid != receipt.guid
        || single.name != receipt.name
        || single.luid != receipt.luid
        || single.interface_index != receipt.interface_index
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "recovered adapter identity is ambiguous or changed",
        ));
    }
    let api = Api::load(dll)?;
    let name = wide_nul_checked(&receipt.name, "adapter receipt name contains interior NUL")?;
    // SAFETY: name is terminated and live. This exact recovery path never starts a session.
    let Some(adapter) = NonNull::new(unsafe { (api.open_adapter)(name.as_ptr()) }) else {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_NOT_FOUND.cast_signed()) {
            return Ok(verify_adapter_closed(receipt, before));
        }
        return Err(error);
    };
    let owner = AdapterOwnership { api, adapter };
    let mut luid = NET_LUID_LH { Value: 0 };
    // SAFETY: `owner.adapter` remains live until `owner` drops below.
    unsafe { (owner.api.get_adapter_luid)(owner.adapter.as_ptr(), &raw mut luid) };
    // SAFETY: `NET_LUID_LH.Value` is valid for every initialized LUID.
    if unsafe { luid.Value } != receipt.luid {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "opened recovery adapter LUID differs",
        ));
    }
    drop(owner);
    Ok(verify_adapter_closed(receipt, before))
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "Wintun session closed")
}

/// Restrict a new IPv4 socket to one explicitly approved outbound interface.
///
/// Call only in the existing pre-bind/pre-connect platform policy. This affects
/// this socket's route selection and never edits system routes or interface metrics.
///
/// # Errors
/// Returns validation or Winsock `setsockopt` errors; invalid interfaces fail closed.
pub fn protect_ipv4_socket(socket: RawSocket, interface_index: u32) -> io::Result<()> {
    if interface_index == 0 || interface_index > 0x00ff_ffff {
        return Err(invalid("IPv4 interface index outside 24-bit nonzero range"));
    }
    let socket =
        usize::try_from(socket).map_err(|_| invalid("socket handle outside platform range"))?;
    let index = interface_index.to_be();
    // SAFETY: setsockopt borrows a live, correctly sized DWORD. Invalid socket
    // identifiers are rejected by Winsock; ownership is never taken or retained.
    let result = unsafe {
        setsockopt(
            socket,
            IPPROTO_IP,
            IP_UNICAST_IF,
            (&raw const index).cast(),
            4,
        )
    };
    if result == SOCKET_ERROR {
        // SAFETY: `WSAGetLastError` reads the calling thread's Winsock error code.
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(())
}

/// Binds an IPv6 socket to the given Windows interface index via `IPV6_UNICAST_IF` (host byte order).
///
/// # Errors
/// Returns an error if the interface index is zero, the socket handle is outside platform range,
/// or Winsock `setsockopt(IPV6_UNICAST_IF)` fails.
pub fn protect_ipv6_socket(socket: RawSocket, ipv6_interface_index: u32) -> io::Result<()> {
    use windows_sys::Win32::Networking::WinSock::{IPPROTO_IPV6, IPV6_UNICAST_IF};

    if ipv6_interface_index == 0 {
        return Err(invalid("IPv6 interface index must be nonzero"));
    }
    let socket =
        usize::try_from(socket).map_err(|_| invalid("socket handle outside platform range"))?;
    let index = ipv6_interface_index;
    // SAFETY: setsockopt borrows a live, correctly sized host-byte-order DWORD for IPV6_UNICAST_IF.
    // Invalid socket identifiers are rejected by Winsock; ownership is never taken or retained.
    let result = unsafe {
        setsockopt(
            socket,
            IPPROTO_IPV6,
            IPV6_UNICAST_IF,
            (&raw const index).cast(),
            4,
        )
    };
    if result == SOCKET_ERROR {
        // SAFETY: `WSAGetLastError` reads the calling thread's Winsock error code.
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(())
}

fn native_guid(guid: AdapterGuid) -> GUID {
    GUID::from_u128(u128::from_be_bytes(guid.0))
}
fn portable_guid(guid: GUID) -> AdapterGuid {
    let mut bytes = [0; 16];
    bytes[0..4].copy_from_slice(&guid.data1.to_be_bytes());
    bytes[4..6].copy_from_slice(&guid.data2.to_be_bytes());
    bytes[6..8].copy_from_slice(&guid.data3.to_be_bytes());
    bytes[8..16].copy_from_slice(&guid.data4);
    AdapterGuid(bytes)
}

/// Enumerate adapter identities without starting sessions or changing the network.
///
/// # Errors
/// Returns Windows query, bounded-buffer, or malformed-inventory errors.
pub fn adapter_snapshot() -> io::Result<Vec<AdapterIdentity>> {
    const {
        assert!(align_of::<IP_ADAPTER_ADDRESSES_LH>() <= align_of::<u64>());
    }
    let mut bytes = 0u32;
    let flags = GAA_FLAG_INCLUDE_ALL_INTERFACES;
    // SAFETY: Sizing query passes null buffer and valid out-pointer `bytes`.
    let result = unsafe {
        GetAdaptersAddresses(
            u32::from(AF_UNSPEC),
            flags,
            null(),
            null_mut(),
            &raw mut bytes,
        )
    };
    if result == NO_ERROR && bytes == 0 {
        return Ok(Vec::new());
    }
    if result != ERROR_BUFFER_OVERFLOW {
        return Err(io::Error::from_raw_os_error(result.cast_signed()));
    }
    for _ in 0..4 {
        if bytes == 0 || bytes > 16 * 1024 * 1024 {
            return Err(io::Error::other("adapter inventory outside 16MiB bound"));
        }
        let word_len = usize::try_from(bytes)
            .map_err(|_| io::Error::other("adapter inventory size overflow"))?
            .div_ceil(size_of::<u64>());
        let mut storage = vec![0u64; word_len];
        let base = storage.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let mut actual = u32::try_from(size_of_val(storage.as_slice())).unwrap_or(bytes);
        // SAFETY: `storage` is `u64`-aligned (`>= align_of::<IP_ADAPTER_ADDRESSES_LH>()`) with
        // `actual` writable bytes.
        let result = unsafe {
            GetAdaptersAddresses(u32::from(AF_UNSPEC), flags, null(), base, &raw mut actual)
        };
        if result == ERROR_BUFFER_OVERFLOW {
            bytes = actual;
            continue;
        }
        if result != NO_ERROR {
            return Err(io::Error::from_raw_os_error(result.cast_signed()));
        }
        let start = storage.as_ptr().addr();
        let end = start + size_of_val(storage.as_slice());
        let mut row = base.cast_const();
        let mut result = Vec::new();
        while !row.is_null() {
            if result.len() >= 4096
                || !in_buffer(
                    row.addr(),
                    size_of::<IP_ADAPTER_ADDRESSES_LH>(),
                    start,
                    end,
                )
            {
                return Err(io::Error::other("malformed adapter linked list"));
            }
            // SAFETY: `row` is non-null and lies wholly within `[start, end)` of `storage`.
            // On 32-bit Windows (WOW64 / i686), `GetAdaptersAddresses` may place subsequent
            // `IP_ADAPTER_ADDRESSES_LH` nodes at 4-byte-aligned offsets despite 8-byte alignment
            // requirements, so read by value via `read_unaligned`.
            let adapter = unsafe { std::ptr::read_unaligned(row) };
            let name = bounded_wide(adapter.FriendlyName, start, end)?;
            let mut guid = GUID::from_u128(0);
            // SAFETY: `adapter.Luid` is live and `guid` is writable.
            let status =
                unsafe { ConvertInterfaceLuidToGuid(&raw const adapter.Luid, &raw mut guid) };
            if status != NO_ERROR {
                return Err(io::Error::from_raw_os_error(status.cast_signed()));
            }
            // SAFETY: `NET_LUID_LH.Value` is valid for every initialized LUID.
            let luid = unsafe { adapter.Luid.Value };
            // SAFETY: `Anonymous1.Anonymous.IfIndex` is populated by `GetAdaptersAddresses`.
            let interface_index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
            result.push(AdapterIdentity {
                name,
                guid: portable_guid(guid),
                luid,
                interface_index,
            });
            row = adapter.Next.cast_const();
        }
        return Ok(result);
    }
    Err(io::Error::other(
        "adapter inventory changed during bounded retries",
    ))
}

fn in_buffer(address: usize, bytes: usize, start: usize, end: usize) -> bool {
    address >= start && address.checked_add(bytes).is_some_and(|last| last <= end)
}

fn bounded_wide(pointer: *const u16, start: usize, end: usize) -> io::Result<String> {
    if pointer.is_null() {
        return Ok(String::new());
    }
    let address = pointer.addr();
    if !pointer.is_aligned() || !in_buffer(address, 2, start, end) {
        return Err(io::Error::other("adapter name outside inventory buffer"));
    }
    let limit = ((end - address) / 2).min(512);
    // SAFETY: validated pointer range/alignment; length is bounded by allocation.
    let values = unsafe { std::slice::from_raw_parts(pointer, limit) };
    let count = values
        .iter()
        .position(|v| *v == 0)
        .ok_or_else(|| io::Error::other("unterminated adapter name"))?;
    let prefix = values
        .get(..count)
        .ok_or_else(|| io::Error::other("unterminated adapter name"))?;
    String::from_utf16(prefix).map_err(|_| io::Error::other("invalid adapter name UTF-16"))
}

fn checked_parts_total(parts: &[&[u8]], mtu: usize) -> io::Result<u32> {
    let mut total = 0usize;
    for slice in parts {
        total = total
            .checked_add(slice.len())
            .ok_or_else(|| invalid("packet length overflow"))?;
    }
    if total == 0 || total > mtu {
        return Err(invalid("outgoing packet violates configured MTU"));
    }
    u32::try_from(total).map_err(|_| invalid("packet length overflow"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_registration_changes_only_after_success_and_rejects_other_paths() {
        let first = Path::new("C:/approved/wintun.dll");
        let other = Path::new("C:/different/wintun.dll");
        let mut state = LibraryPath::default();
        assert!(state.accepts(first).is_ok());
        assert!(state.accepts(other).is_ok());
        assert!(state.path.is_none()); // failed loads do not claim the registry
        state.record_success(first.to_owned());
        assert!(state.accepts(first).is_ok());
        assert_eq!(
            state.accepts(other).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(state.path.as_deref(), Some(first));
    }

    #[test]
    fn native_guid_preserves_exact_textual_identity() {
        let guid = AdapterGuid::parse("cfb12ea1-a0bf-41db-a391-74dbba315d68").unwrap();
        assert_eq!(portable_guid(native_guid(guid)), guid);
    }

    #[test]
    fn invalid_policy_inputs_do_not_touch_winsock() {
        assert_eq!(
            protect_ipv4_socket(RawSocket::MAX, 0).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            protect_ipv4_socket(RawSocket::MAX, 0x0100_0000)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            protect_ipv6_socket(RawSocket::MAX, 0).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn buffer_bounds_reject_overflow_and_truncation() {
        assert!(in_buffer(100, 20, 100, 120));
        assert!(!in_buffer(99, 20, 100, 120));
        assert!(!in_buffer(100, 21, 100, 120));
        assert!(!in_buffer(usize::MAX, 2, 100, usize::MAX));
    }

    #[test]
    fn wide_nul_checked_rejects_interior_nul() {
        assert_eq!(
            wide_nul_checked("abc\0def", "interior nul").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(wide_nul_checked("ok", "interior nul").unwrap(), vec![b'o'.into(), b'k'.into(), 0]);
    }

    #[test]
    fn checked_parts_total_validates_split_lengths_and_mtu() {
        assert_eq!(
            checked_parts_total(&[], 1500).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            checked_parts_total(&[&[], &[]], 1500).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(checked_parts_total(&[&[1u8; 40], &[2u8; 1460]], 1500).unwrap(), 1500);
        assert_eq!(
            checked_parts_total(&[&[1u8; 40], &[2u8; 1461]], 1500)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
