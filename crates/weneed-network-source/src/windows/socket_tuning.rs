// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Windows host interface enumeration, socket tuning, `ConnectEx` TFO, and spoof guard.

use super::{
    CancelIoEx, CloseHandle, CreateEventW, GetLastError, WaitForSingleObject, checked_buf_read,
    cstr_lossy_bounded, fetch_adapters_addresses_buffer, ip_from_socket_address,
    query_adapter_dns_info, wstr_lossy_bounded,
};
use std::ffi::c_void;
use std::mem::size_of;
use std::net::{IpAddr, SocketAddr};
use std::ptr::{null, null_mut};
use std::time::Instant;
use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GAA_FLAG_INCLUDE_ALL_INTERFACES, GAA_FLAG_INCLUDE_PREFIX, IP_ADAPTER_ADDRESSES_LH,
    IP_ADAPTER_UNICAST_ADDRESS_LH,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

#[link(name = "ws2_32")]
unsafe extern "system" {
    fn WSAIoctl(
        s: usize,
        dw_io_control_code: u32,
        lpv_in_buffer: *const c_void,
        cb_in_buffer: u32,
        lpv_out_buffer: *mut c_void,
        cb_out_buffer: u32,
        lpcb_bytes_returned: *mut u32,
        lp_overlapped: *mut WinOverlapped,
        lp_completion_routine: *const c_void,
    ) -> i32;
    fn WSAGetOverlappedResult(
        s: usize,
        lp_overlapped: *mut WinOverlapped,
        lpcb_transfer: *mut u32,
        f_wait: i32,
        lpdw_flags: *mut u32,
    ) -> i32;
}

/// Enumerates Windows host network adapters with LUID/index, interface type, and unicast IPs.
///
/// # Errors
/// Returns an error if `GetAdaptersAddresses` fails or exceeds linked-list safety caps.
pub fn query_windows_host_interfaces() -> std::io::Result<Vec<crate::HostInterfaceInfo>> {
    let flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_ALL_INTERFACES;
    let storage = fetch_adapters_addresses_buffer(flags).map_err(std::io::Error::other)?;
    let mut out = Vec::new();
    if storage.is_empty() {
        return Ok(out);
    }
    let start = storage.as_ptr().addr();
    let end = start + size_of_val(storage.as_slice());
    let mut adapter = storage.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    let mut adapter_count = 0usize;
    while !adapter.is_null() {
        adapter_count += 1;
        if adapter_count > 4096 {
            return Err(std::io::Error::other(
                "adapter linked-list safety cap exceeded",
            ));
        }
        // SAFETY: `storage` backing `[start, end)` is live and zero-initialized.
        let row = unsafe { checked_buf_read::<IP_ADAPTER_ADDRESSES_LH>(adapter, start, end) }
            .map_err(std::io::Error::other)?;
        let mut ips = Vec::new();
        let mut unicast = row.FirstUnicastAddress.cast_const();
        let mut unicast_count = 0usize;
        while !unicast.is_null() {
            unicast_count += 1;
            if unicast_count > 4096 {
                return Err(std::io::Error::other(
                    "unicast linked-list safety cap exceeded",
                ));
            }
            // SAFETY: `storage` backing `[start, end)` is live and zero-initialized.
            let item =
                unsafe { checked_buf_read::<IP_ADAPTER_UNICAST_ADDRESS_LH>(unicast, start, end) }
                    .map_err(std::io::Error::other)?;
            if let Some(ip) = ip_from_socket_address(&item.Address, start, end) {
                let keep = match ip {
                    IpAddr::V4(v4) => !v4.is_unspecified() && !v4.is_multicast(),
                    IpAddr::V6(v6) => {
                        !v6.is_unspecified() && !v6.is_multicast() && !v6.is_unicast_link_local()
                    }
                };
                if keep {
                    ips.push(ip);
                }
            }
            unicast = item.Next.cast_const();
        }
        let name = cstr_lossy_bounded(row.AdapterName, start, end);
        let friendly_name = wstr_lossy_bounded(row.FriendlyName, start, end);
        let description = wstr_lossy_bounded(row.Description, start, end);
        let is_tunnel = row.IfType == 53
            || row.IfType == 131
            || name.starts_with("WeneedTcp-")
            || friendly_name.starts_with("WeneedTcp-")
            || description.to_ascii_lowercase().contains("wintun");
        let kind = match row.IfType {
            6 => crate::HostInterfaceKind::Ethernet,
            71 => crate::HostInterfaceKind::Wifi,
            243 | 244 => crate::HostInterfaceKind::Cellular,
            _ => crate::HostInterfaceKind::Other,
        };
        // SAFETY: `Anonymous1.Anonymous.IfIndex` is populated by `GetAdaptersAddresses`.
        let if_index = unsafe { row.Anonymous1.Anonymous.IfIndex };
        out.push(crate::HostInterfaceInfo {
            index: if if_index != 0 {
                if_index
            } else {
                row.Ipv6IfIndex
            },
            name,
            friendly_name: (!friendly_name.is_empty()).then_some(friendly_name),
            is_up: row.OperStatus == 1,
            is_loopback: row.IfType == 24,
            is_tunnel,
            kind,
            ips,
        });
        adapter = row.Next.cast_const();
    }
    Ok(out)
}

fn find_windows_adapter<'a>(
    adapters: &'a [crate::AdapterDnsInfo],
    iface: &str,
) -> Option<&'a crate::AdapterDnsInfo> {
    adapters.iter().find(|a| {
        a.name == iface
            || a.friendly_name == iface
            || a.name.eq_ignore_ascii_case(iface)
            || a.friendly_name.eq_ignore_ascii_case(iface)
    })
}

/// Pins a Windows socket to an adapter via `IP_UNICAST_IF` / `IPV6_UNICAST_IF`.
///
/// When `verify_bound_ip` is `Some(ip)`, verifies `ip` is assigned to that adapter (unless
/// it is loopback on the loopback adapter) and fails on wildcard binds.
///
/// # Errors
/// Returns an error if the interface is unknown, `verify_bound_ip` mismatches, or `setsockopt` fails.
pub fn bind_windows_unicast_if(
    sock: std::os::windows::io::BorrowedSocket<'_>,
    iface: &str,
    is_ipv6: bool,
    verify_bound_ip: Option<IpAddr>,
) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket as _;
    use windows_sys::Win32::Networking::WinSock::{
        IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET, SOCKET_ERROR,
        WSAGetLastError, setsockopt,
    };

    let adapters = query_adapter_dns_info().map_err(std::io::Error::other)?;
    let Some(adapter) = find_windows_adapter(&adapters, iface) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("unknown Windows interface: {iface}"),
        ));
    };
    if let Some(bound_ip) = verify_bound_ip {
        let canon = bound_ip.to_canonical();
        if canon.is_unspecified() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "inbound listen.bindInterface on wildcard addresses is unsupported on Windows; use specific NIC IPs or hostSelection",
            ));
        }
        let owns_ip = match canon {
            IpAddr::V4(v4) => {
                adapter.ipv4_addresses.contains(&v4)
                    || (adapter.is_loopback && v4.is_loopback())
            }
            IpAddr::V6(v6) => {
                adapter.ipv6_addresses.contains(&v6)
                    || (adapter.is_loopback && v6.is_loopback())
            }
        };
        if !owns_ip {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                format!("bound IP {canon} is not configured on interface {iface}"),
            ));
        }
    }

    let raw_sock: SOCKET = usize::try_from(sock.as_raw_socket())
        .map_err(|_| std::io::Error::other("socket handle overflow"))?;
    if is_ipv6 {
        if adapter.ipv6_if_index == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                format!("Windows interface {iface} has no IPv6 interface index"),
            ));
        }
        let idx = adapter.ipv6_if_index;
        // SAFETY: `raw_sock` is borrowed live from `sock` and `idx` is a 4-byte `u32` option value.
        let rc = unsafe {
            setsockopt(
                raw_sock,
                IPPROTO_IPV6,
                IPV6_UNICAST_IF,
                (&raw const idx).cast::<u8>(),
                4,
            )
        };
        if rc == SOCKET_ERROR {
            // SAFETY: `WSAGetLastError` reads the calling thread's Winsock error code.
            return Err(std::io::Error::from_raw_os_error(unsafe {
                WSAGetLastError()
            }));
        }
    } else {
        if adapter.if_index == 0 || adapter.if_index > 0x00ff_ffff {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                format!("Windows interface {iface} has no valid 24-bit IPv4 interface index"),
            ));
        }
        let idx = adapter.if_index.to_be();
        // SAFETY: `raw_sock` is borrowed live from `sock` and `idx` is a 4-byte big-endian `u32`.
        let rc = unsafe {
            setsockopt(
                raw_sock,
                IPPROTO_IP,
                IP_UNICAST_IF,
                (&raw const idx).cast::<u8>(),
                4,
            )
        };
        if rc == SOCKET_ERROR {
            // SAFETY: `WSAGetLastError` reads the calling thread's Winsock error code.
            return Err(std::io::Error::from_raw_os_error(unsafe {
                WSAGetLastError()
            }));
        }
    }
    Ok(())
}

/// Applies Windows-specific `SocketTuningOptions` (`IP_DONTFRAGMENT`/`IPV6_DONTFRAG`, `TCP_FASTOPEN`,
/// and returns non-fatal warnings for unsupported Linux/BSD options).
///
/// # Errors
/// Returns an error if `freebind` is requested (fail-closed) or `bind_interface` fails.
pub fn apply_windows_socket_tuning(
    sock: std::os::windows::io::BorrowedSocket<'_>,
    options: &crate::SocketTuningOptions<'_>,
    bound_ip_check: Option<IpAddr>,
) -> std::io::Result<Vec<String>> {
    use std::os::windows::io::AsRawSocket as _;
    use windows_sys::Win32::Networking::WinSock::{
        IPPROTO_IP, IPPROTO_IPV6, IPPROTO_TCP, SOCKET, SOCKET_ERROR, WSAGetLastError, setsockopt,
    };

    const WIN_IP_DONTFRAGMENT: i32 = 14;
    const WIN_IPV6_DONTFRAG: i32 = 14;
    const WIN_TCP_FASTOPEN: i32 = 15;

    let mut warnings = Vec::new();
    let raw_sock: SOCKET = usize::try_from(sock.as_raw_socket())
        .map_err(|_| std::io::Error::other("socket handle overflow"))?;

    if options.freebind {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "freebind is unsupported on Windows (failing closed)",
        ));
    }
    if options.routing_table.is_some() {
        warnings.push("routingTable (SO_SETFIB) is unsupported on Windows; ignored".to_owned());
    }
    if let Some(iface) = options.bind_interface {
        bind_windows_unicast_if(sock, iface, options.is_ipv6, bound_ip_check)?;
    }
    if options.reuse_port {
        warnings.push("reuseAddr (SO_REUSEPORT) is not supported on Windows; ignored".to_owned());
    }
    if options.routing_mark != 0 {
        warnings.push("routingMark is ignored on non-Linux hosts".to_owned());
    }
    if options.tcp_multi_path {
        warnings.push("tcpMultiPath (MPTCP) is not supported on Windows; ignored".to_owned());
    }
    if let Some(cc) = options.tcp_congestion {
        warnings.push(format!(
            "tcpCongestion ({cc}) is not supported on Windows; ignored"
        ));
    }
    if options.tcp_user_timeout_ms > 0 {
        warnings.push("tcpUserTimeoutMs is ignored on non-Linux hosts".to_owned());
    }
    if options.tcp_window_clamp > 0 {
        warnings.push("tcpWindowClamp is not supported on Windows; ignored".to_owned());
    }
    if options.tcp_max_seg > 0 {
        warnings.push("tcpMaxSeg is not supported on Windows; ignored".to_owned());
    }

    if !options.is_tcp && options.udp_fragment == Some(false) {
        let val: i32 = 1;
        let (level, opt) = if options.is_ipv6 {
            (IPPROTO_IPV6, WIN_IPV6_DONTFRAG)
        } else {
            (IPPROTO_IP, WIN_IP_DONTFRAGMENT)
        };
        // SAFETY: `raw_sock` is borrowed live from `sock` and `val` is a 4-byte `i32` option value.
        let rc = unsafe { setsockopt(raw_sock, level, opt, (&raw const val).cast::<u8>(), 4) };
        if rc == SOCKET_ERROR {
            // SAFETY: `WSAGetLastError` reads the calling thread's Winsock error code.
            let err = std::io::Error::from_raw_os_error(unsafe { WSAGetLastError() });
            warnings.push(format!(
                "udpFragment=false unsupported on Windows socket: {err}"
            ));
        }
    }

    if options.is_tcp && options.tcp_fast_open {
        if options.tcp_fast_open_queue_length != 0 {
            warnings.push(
                "tcpFastOpenQueueLength is not configurable on Windows; enabling TFO with OS default"
                    .to_owned(),
            );
        }
        let val: i32 = 1;
        // SAFETY: `raw_sock` is borrowed live from `sock` and `val` is a 4-byte `i32` option value.
        let rc = unsafe {
            setsockopt(
                raw_sock,
                IPPROTO_TCP,
                WIN_TCP_FASTOPEN,
                (&raw const val).cast::<u8>(),
                4,
            )
        };
        if rc == SOCKET_ERROR {
            // SAFETY: `WSAGetLastError` reads the calling thread's Winsock error code.
            let err = std::io::Error::from_raw_os_error(unsafe { WSAGetLastError() });
            warnings.push(format!(
                "tcpFastOpen unsupported on Windows socket: {err}"
            ));
        }
    }

    Ok(warnings)
}

const SIO_GET_EXTENSION_FUNCTION_POINTER: u32 = 0xC800_0006;
const SO_UPDATE_CONNECT_CONTEXT: i32 = 0x7010;
const WSA_IO_PENDING: i32 = 997;
const WAIT_OBJECT_0: u32 = 0;
const WAIT_TIMEOUT: u32 = 258;

#[repr(C)]
#[derive(Clone, Copy)]
struct WinGuid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

const WSAID_CONNECTEX: WinGuid = WinGuid {
    data1: 0x25a2_07b9,
    data2: 0xddf3,
    data3: 0x4660,
    data4: [0x8e, 0xe9, 0x76, 0xe5, 0x8c, 0x74, 0x06, 0x3e],
};

#[repr(C)]
pub(super) struct WinOverlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    h_event: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
#[allow(
    clippy::struct_field_names,
    reason = "Winsock SOCKADDR_IN ABI field names"
)]
struct WinSockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: [u8; 4],
    sin_zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
#[allow(
    clippy::struct_field_names,
    reason = "Winsock SOCKADDR_IN6 ABI field names"
)]
struct WinSockAddrIn6 {
    sin6_family: u16,
    sin6_port: u16,
    sin6_flowinfo: u32,
    sin6_addr: [u8; 16],
    sin6_scope_id: u32,
}

type ConnectExFn = unsafe extern "system" fn(
    s: usize,
    name: *const c_void,
    namelen: i32,
    lp_send_buffer: *const c_void,
    dw_send_data_length: u32,
    lpdw_bytes_sent: *mut u32,
    lp_overlapped: *mut WinOverlapped,
) -> i32;

const _: () = {
    assert!(ERROR_NOT_FOUND == 1168);
    assert!(size_of::<WinGuid>() == 16);
    assert!(size_of::<WinOverlapped>() == 3 * size_of::<usize>() + 8);
    assert!(size_of::<WinSockAddrIn>() == 16);
    assert!(size_of::<WinSockAddrIn6>() == 28);
    assert!(size_of::<Option<ConnectExFn>>() == size_of::<*const c_void>());
};

struct EventHandleGuard(*mut c_void);

impl Drop for EventHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `self.0` is an owned Win32 event handle from `CreateEventW`, closed once on drop.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

enum WinTargetSockAddr {
    V4(WinSockAddrIn),
    V6(WinSockAddrIn6),
}

impl WinTargetSockAddr {
    fn from_socket_addr(target: SocketAddr) -> Self {
        match target {
            SocketAddr::V4(v4) => Self::V4(WinSockAddrIn {
                sin_family: AF_INET,
                sin_port: v4.port().to_be(),
                sin_addr: v4.ip().octets(),
                sin_zero: [0; 8],
            }),
            SocketAddr::V6(v6) => Self::V6(WinSockAddrIn6 {
                sin6_family: AF_INET6,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo().to_be(),
                sin6_addr: v6.ip().octets(),
                sin6_scope_id: v6.scope_id(),
            }),
        }
    }

    fn as_ptr_and_len(&self) -> (*const c_void, i32) {
        match self {
            Self::V4(sa) => (
                (&raw const *sa).cast::<c_void>(),
                i32::try_from(size_of::<WinSockAddrIn>()).unwrap_or(16),
            ),
            Self::V6(sa) => (
                (&raw const *sa).cast::<c_void>(),
                i32::try_from(size_of::<WinSockAddrIn6>()).unwrap_or(28),
            ),
        }
    }
}

/// RAII drain guard for an in-flight overlapped `ConnectEx` call.
///
/// Must be declared *after* `EventHandleGuard`, `WinTargetSockAddr`, and `UnsafeCell<WinOverlapped>`
/// on the stack so that even if `is_cancelled()` unwinds via panic, Rust's reverse drop order runs
/// `CancelIoEx` + unconditional `WSAGetOverlappedResult(..., f_wait = 1, ...)` before any of those
/// kernel-referenced buffers or handles can be dropped.
struct PendingConnectExDrainGuard {
    raw_sock: usize,
    sock_handle: HANDLE,
    overlapped: *mut WinOverlapped,
    armed: bool,
}

impl PendingConnectExDrainGuard {
    const fn new(raw_sock: usize, sock_handle: HANDLE, overlapped: *mut WinOverlapped) -> Self {
        Self {
            raw_sock,
            sock_handle,
            overlapped,
            armed: false,
        }
    }

    const fn arm(&mut self) {
        self.armed = true;
    }

    const fn disarm(&mut self) {
        self.armed = false;
    }

    fn cancel_and_drain(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        // SAFETY: While `armed` is true, `ConnectEx` returned `WSA_IO_PENDING` and has not yet
        // completed; `self.sock_handle`/`self.raw_sock` is the live Winsock handle and
        // `self.overlapped` points to the pinned stack `UnsafeCell<WinOverlapped>` declared before
        // this guard. Calling `CancelIoEx` followed unconditionally by
        // `WSAGetOverlappedResult(..., f_wait = 1, ...)` guarantees the kernel finishes touching
        // `overlapped`, `target_sa`, and `initial_data` before return or unwind continues.
        unsafe {
            let cancel_rc = CancelIoEx(self.sock_handle, self.overlapped);
            if cancel_rc == 0 {
                let err = GetLastError();
                // `ERROR_NOT_FOUND` means the I/O completed just before cancellation ran.
                let _ = err == ERROR_NOT_FOUND;
            }
            let mut drained: u32 = 0;
            let mut flags: u32 = 0;
            let _ = WSAGetOverlappedResult(
                self.raw_sock,
                self.overlapped,
                &raw mut drained,
                1,
                &raw mut flags,
            );
        }
    }
}

impl Drop for PendingConnectExDrainGuard {
    fn drop(&mut self) {
        self.cancel_and_drain();
    }
}

fn load_connect_ex_fn(raw_sock: usize) -> std::io::Result<ConnectExFn> {
    use windows_sys::Win32::Networking::WinSock::SOCKET_ERROR;

    let guid = WSAID_CONNECTEX;
    let mut connect_ex_fn: Option<ConnectExFn> = None;
    let mut bytes_returned: u32 = 0;
    let guid_len = u32::try_from(size_of::<WinGuid>()).unwrap_or(16);
    let fn_len = u32::try_from(size_of::<Option<ConnectExFn>>()).unwrap_or(8);
    // SAFETY: `raw_sock` is a live Winsock socket handle; `guid`, `connect_ex_fn`, and
    // `bytes_returned` are initialized stack storage matching `SIO_GET_EXTENSION_FUNCTION_POINTER`.
    let ioctl_rc = unsafe {
        WSAIoctl(
            raw_sock,
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            (&raw const guid).cast::<c_void>(),
            guid_len,
            (&raw mut connect_ex_fn).cast::<c_void>(),
            fn_len,
            &raw mut bytes_returned,
            null_mut(),
            null(),
        )
    };
    if ioctl_rc == SOCKET_ERROR
        || usize::try_from(bytes_returned).ok() != Some(size_of::<Option<ConnectExFn>>())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Winsock ConnectEx extension function unavailable",
        ));
    }
    connect_ex_fn.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Winsock ConnectEx extension pointer was null",
        )
    })
}

/// Waits for a pending overlapped `ConnectEx` in bounded `<= 25ms` slices, cancelling and
/// synchronously draining via `drain_guard` (`CancelIoEx` + `WSAGetOverlappedResult(..., 1, ...)`)
/// on cancel/timeout/error/unwind.
///
/// # Safety
/// `raw_sock`, `event`, and `overlapped` must remain live and correspond to an armed in-flight
/// `ConnectEx` operation whose send/address buffers outlive this call and `drain_guard`, and no
/// Rust `&WinOverlapped` reference may alias `overlapped` while in flight.
unsafe fn wait_connect_ex_overlapped(
    raw_sock: usize,
    event: HANDLE,
    overlapped: *mut WinOverlapped,
    drain_guard: &mut PendingConnectExDrainGuard,
    deadline: Instant,
    is_cancelled: &dyn Fn() -> bool,
) -> std::io::Result<u32> {
    use windows_sys::Win32::Networking::WinSock::WSAGetLastError;

    loop {
        if is_cancelled() {
            drain_guard.cancel_and_drain();
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "Windows ConnectEx cancelled",
            ));
        }
        let now = Instant::now();
        if now >= deadline {
            drain_guard.cancel_and_drain();
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "Windows ConnectEx timed out",
            ));
        }
        let rem_ms = deadline.saturating_duration_since(now).as_millis();
        let slice_ms = u32::try_from(rem_ms.clamp(1, 25)).unwrap_or(25);
        // SAFETY: `event` is a live Win32 event handle kept alive by the caller.
        let wait_rc = unsafe { WaitForSingleObject(event, slice_ms) };
        match wait_rc {
            WAIT_OBJECT_0 => {
                let mut transferred: u32 = 0;
                let mut flags: u32 = 0;
                // SAFETY: `raw_sock` and `overlapped` belong to the signaled `ConnectEx`;
                // `f_wait = 1` retrieves final Winsock status and bytes transferred without
                // forming any Rust reference aliasing `overlapped`.
                let ok = unsafe {
                    WSAGetOverlappedResult(
                        raw_sock,
                        overlapped,
                        &raw mut transferred,
                        1,
                        &raw mut flags,
                    )
                };
                // Overlapped I/O has completed (success or error); kernel no longer holds buffers.
                drain_guard.disarm();
                if ok == 0 {
                    // SAFETY: `WSAGetOverlappedResult` translates NTSTATUS directly to Winsock
                    // `WSAE*` errors readable via `WSAGetLastError`.
                    return Err(std::io::Error::from_raw_os_error(unsafe {
                        WSAGetLastError()
                    }));
                }
                return Ok(transferred);
            }
            WAIT_TIMEOUT => {}
            _ => {
                let wait_err = std::io::Error::last_os_error();
                drain_guard.cancel_and_drain();
                return Err(wait_err);
            }
        }
    }
}

/// Performs a blocking Windows `ConnectEx` SYN-with-data TFO connect on a bound TCP socket,
/// polling for cancellation and `deadline` in bounded `<= 25ms` slices and finalizing with
/// `SO_UPDATE_CONNECT_CONTEXT`.
///
/// # Errors
/// Returns `Unsupported` if `ConnectEx` cannot be loaded via `WSAIoctl`, `Interrupted` on
/// cancellation, `TimedOut` when `deadline` elapses, or the OS Winsock connect error.
pub fn connect_windows_tfo_blocking(
    sock: std::os::windows::io::BorrowedSocket<'_>,
    target: SocketAddr,
    initial_data: &[u8],
    deadline: Instant,
    is_cancelled: &dyn Fn() -> bool,
) -> std::io::Result<crate::WindowsTfoConnectResult> {
    use std::cell::UnsafeCell;
    use std::os::windows::io::AsRawSocket as _;
    use windows_sys::Win32::Networking::WinSock::{
        SOCKET, SOCKET_ERROR, SOL_SOCKET, WSAGetLastError, setsockopt,
    };

    if is_cancelled() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "Windows ConnectEx cancelled before start",
        ));
    }
    if Instant::now() >= deadline {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "Windows ConnectEx deadline exceeded before start",
        ));
    }

    let raw_sock: SOCKET = usize::try_from(sock.as_raw_socket())
        .map_err(|_| std::io::Error::other("socket handle overflow"))?;
    let sock_handle: HANDLE = std::ptr::without_provenance_mut(raw_sock);
    let connect_ex = load_connect_ex_fn(raw_sock)?;

    // SAFETY: `CreateEventW(NULL, TRUE, FALSE, NULL)` allocates an unnamed manual-reset event.
    let event_raw = unsafe { CreateEventW(null(), 1, 0, null()) };
    if event_raw.is_null() || event_raw == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    // Stack drop order guarantee (reverse declaration order):
    // `drain_guard` drops FIRST, draining `CancelIoEx` + `WSAGetOverlappedResult(..., 1)` before
    // `overlapped`, `target_sa`, `event`, or caller's `initial_data` can drop or unwind.
    let event = EventHandleGuard(event_raw);
    let target_sa = WinTargetSockAddr::from_socket_addr(target);
    let (addr_ptr, addr_len) = target_sa.as_ptr_and_len();
    let (send_ptr, send_len) = if initial_data.is_empty() {
        (null(), 0_u32)
    } else {
        (
            initial_data.as_ptr().cast::<c_void>(),
            u32::try_from(initial_data.len()).unwrap_or(u32::MAX),
        )
    };

    let overlapped = UnsafeCell::new(WinOverlapped {
        internal: 0,
        internal_high: 0,
        offset: 0,
        offset_high: 0,
        h_event: event.0,
    });
    let overlapped_ptr: *mut WinOverlapped = overlapped.get();
    let mut drain_guard = PendingConnectExDrainGuard::new(raw_sock, sock_handle, overlapped_ptr);
    let mut bytes_sent: u32 = 0;

    // SAFETY: `raw_sock` is a live bound Winsock handle; `addr_ptr`/`addr_len` point to live
    // `target_sa`; `send_ptr`/`send_len` point to `initial_data` (or NULL/0); `bytes_sent` and
    // `overlapped_ptr` (inside `UnsafeCell`, with no Rust references formed while in flight)
    // remain live until synchronous completion or `drain_guard` completes/drains cancellation.
    let started = unsafe {
        connect_ex(
            raw_sock,
            addr_ptr,
            addr_len,
            send_ptr,
            send_len,
            &raw mut bytes_sent,
            overlapped_ptr,
        )
    };

    if started == 0 {
        // SAFETY: `WSAGetLastError` reads the calling thread's Winsock error slot.
        let wsa_err = unsafe { WSAGetLastError() };
        if wsa_err != WSA_IO_PENDING {
            return Err(std::io::Error::from_raw_os_error(wsa_err));
        }
        drain_guard.arm();
        // SAFETY: `raw_sock`, `event.0`, `overlapped_ptr`, `target_sa`, and `initial_data` all
        // outlive `drain_guard` and `wait_connect_ex_overlapped`, and no `&WinOverlapped` exists.
        bytes_sent = unsafe {
            wait_connect_ex_overlapped(
                raw_sock,
                event.0,
                overlapped_ptr,
                &mut drain_guard,
                deadline,
                is_cancelled,
            )
        }?;
    }

    // SAFETY: `raw_sock` is a live socket whose `ConnectEx` completed; `SO_UPDATE_CONNECT_CONTEXT`
    // accepts NULL/0 per Winsock specification to finalize peer/local socket state.
    let update_rc = unsafe { setsockopt(raw_sock, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, null(), 0) };
    if update_rc == SOCKET_ERROR {
        // SAFETY: `WSAGetLastError` reads the calling thread's Winsock error slot.
        return Err(std::io::Error::from_raw_os_error(unsafe {
            WSAGetLastError()
        }));
    }

    Ok(crate::WindowsTfoConnectResult {
        bytes_sent: usize::try_from(bytes_sent).unwrap_or(0),
        used_connect_ex: true,
    })
}

pub(crate) fn inject_windows_tcp_spoof_decoy(
    _sock: std::os::windows::io::BorrowedSocket<'_>,
    req: &crate::TcpSpoofDecoyRequest<'_>,
) -> std::io::Result<()> {
    let _ = crate::build_tcp_spoof_packet(
        req.src,
        req.dst,
        req.seq_num,
        req.ack_num,
        req.ttl,
        req.corrupt,
        req.payload,
    )?;
    if let Some(iface) = req.bind_interface {
        let adapters = query_adapter_dns_info().map_err(std::io::Error::other)?;
        if find_windows_adapter(&adapters, iface).is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("unknown Windows interface: {iface}"),
            ));
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "tlsSpoof raw TCP decoy injection is unsupported on Windows without privileged driver (failing closed)",
    ))
}

#[cfg(test)]
mod tfo_warning_tests {
    use std::net::TcpListener;
    use std::os::windows::io::AsSocket as _;

    #[test]
    fn windows_warns_when_tcp_fast_open_queue_length_explicitly_set_including_4096() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let sock = listener.as_socket();

        // Explicit 4096 MUST emit the Windows unsupported-backlog warning.
        let opts_4096 = crate::SocketTuningOptions {
            is_tcp: true,
            tcp_fast_open: true,
            tcp_fast_open_queue_length: 4096,
            ..Default::default()
        };
        let warnings_4096 = super::apply_windows_socket_tuning(sock, &opts_4096, None).unwrap();
        assert!(
            warnings_4096
                .iter()
                .any(|w| w.contains("tcpFastOpenQueueLength is not configurable on Windows")),
            "expected warning for explicit tcpFastOpenQueueLength=4096, got {warnings_4096:?}"
        );

        // Unspecified (0) must NOT emit the backlog warning.
        let opts_default = crate::SocketTuningOptions {
            is_tcp: true,
            tcp_fast_open: true,
            tcp_fast_open_queue_length: 0,
            ..Default::default()
        };
        let warnings_default =
            super::apply_windows_socket_tuning(sock, &opts_default, None).unwrap();
        assert!(
            !warnings_default
                .iter()
                .any(|w| w.contains("tcpFastOpenQueueLength is not configurable on Windows")),
            "did not expect backlog warning when tcpFastOpenQueueLength omitted, got {warnings_default:?}"
        );
    }
}

/// Binds an unbound Windows TCP socket without calling `listen()`.
///
/// Setting `exclusive` enables `SO_EXCLUSIVEADDRUSE` so parallel tests cannot
/// bind the reserved loopback port while the returned `TcpStream` stays alive.
///
/// # Errors
/// Returns the underlying Winsock error if socket creation, `setsockopt`, or `bind` fails.
#[cfg(any(test, feature = "test-support"))]
pub fn bind_windows_test_tcp_stream(
    bind_addr: SocketAddr,
    exclusive: bool,
) -> std::io::Result<std::net::TcpStream> {
    use std::net::{Ipv4Addr, TcpStream, UdpSocket};
    use std::os::windows::io::{FromRawSocket as _, RawSocket};
    use std::sync::Once;
    use windows_sys::Win32::Networking::WinSock::{
        INVALID_SOCKET, IPPROTO_TCP, SO_EXCLUSIVEADDRUSE, SOCK_STREAM, SOCKET_ERROR, SOL_SOCKET,
        WSA_FLAG_OVERLAPPED, WSAGetLastError, WSASocketW, bind, setsockopt,
    };

    static WINSOCK_INIT: Once = Once::new();
    WINSOCK_INIT.call_once(|| {
        let _ = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0));
    });

    let family = if bind_addr.is_ipv6() { AF_INET6 } else { AF_INET };
    // SAFETY: `WINSOCK_INIT` above has initialized Winsock via a standard socket before calling `WSASocketW`.
    let raw = unsafe {
        WSASocketW(
            i32::from(family),
            SOCK_STREAM,
            IPPROTO_TCP,
            null(),
            0,
            WSA_FLAG_OVERLAPPED,
        )
    };
    if raw == INVALID_SOCKET {
        // SAFETY: `WSAGetLastError` reads the calling thread's Winsock error slot.
        return Err(std::io::Error::from_raw_os_error(unsafe {
            WSAGetLastError()
        }));
    }

    let socket = RawSocket::try_from(raw)
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    // SAFETY: `socket` is the validated fresh, uniquely owned Winsock socket; `TcpStream` closes it on drop.
    let stream = unsafe { TcpStream::from_raw_socket(socket) };
    if exclusive {
        let enabled = 1_i32;
        // SAFETY: `raw` is live and unbound; `enabled` is a 4-byte Win32 BOOL.
        let rc = unsafe {
            setsockopt(
                raw,
                SOL_SOCKET,
                SO_EXCLUSIVEADDRUSE,
                (&raw const enabled).cast(),
                4,
            )
        };
        if rc == SOCKET_ERROR {
            // SAFETY: `WSAGetLastError` reads the calling thread's Winsock error slot.
            return Err(std::io::Error::from_raw_os_error(unsafe {
                WSAGetLastError()
            }));
        }
    }

    let sa = WinTargetSockAddr::from_socket_addr(bind_addr);
    let (ptr, len) = sa.as_ptr_and_len();
    // SAFETY: `raw` is live and unbound, and `ptr`/`len` point to live `sa`.
    let bind_rc = unsafe { bind(raw, ptr.cast(), len) };
    if bind_rc == SOCKET_ERROR {
        // SAFETY: `WSAGetLastError` reads the calling thread's Winsock error slot.
        return Err(std::io::Error::from_raw_os_error(unsafe {
            WSAGetLastError()
        }));
    }
    Ok(stream)
}

#[cfg(test)]
mod tfo_connect_ex_tests {
    use std::io::{Read as _, Write as _};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
    use std::os::windows::io::AsSocket as _;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Networking::WinSock::AF_INET6;

    use super::{
        WinTargetSockAddr, apply_windows_socket_tuning, bind_windows_test_tcp_stream,
        connect_windows_tfo_blocking,
    };

    fn bind_test_tcp_stream(bind_addr: SocketAddr, exclusive: bool) -> TcpStream {
        bind_windows_test_tcp_stream(bind_addr, exclusive).expect("bind Windows test TCP socket")
    }

    fn create_bound_tfo_client_stream(is_ipv6: bool) -> TcpStream {
        let ip = if is_ipv6 {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        };
        let stream = bind_test_tcp_stream(SocketAddr::new(ip, 0), false);
        let opts = crate::SocketTuningOptions {
            is_tcp: true,
            is_ipv6,
            tcp_fast_open: true,
            ..Default::default()
        };
        let _ = apply_windows_socket_tuning(stream.as_socket(), &opts, None)
            .expect("apply_windows_socket_tuning");
        stream
    }

    #[test]
    fn windows_connect_ex_ipv4_syn_with_data_echo_and_update_context() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind v4 listener");
        let _ = apply_windows_socket_tuning(
            listener.as_socket(),
            &crate::SocketTuningOptions {
                is_tcp: true,
                tcp_fast_open: true,
                ..Default::default()
            },
            None,
        );
        let target = listener.local_addr().expect("listener addr");

        let initial = b"HELLO-WINDOWS-TFO-SYN-DATA-V4";
        let followup = b"FOLLOWUP-PAYLOAD-V4";
        let srv = thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept");
            conn.set_read_timeout(Some(Duration::from_secs(5))).ok();
            let mut got_initial = vec![0_u8; initial.len()];
            conn.read_exact(&mut got_initial).expect("read initial");
            assert_eq!(got_initial.as_slice(), initial);
            conn.write_all(b"ECHO-1").expect("write echo 1");

            let mut got_follow = vec![0_u8; followup.len()];
            conn.read_exact(&mut got_follow).expect("read followup");
            assert_eq!(got_follow.as_slice(), followup);
            conn.write_all(b"ECHO-2").expect("write echo 2");
        });

        let mut client = create_bound_tfo_client_stream(false);
        let res = connect_windows_tfo_blocking(
            client.as_socket(),
            target,
            initial,
            Instant::now() + Duration::from_secs(5),
            &|| false,
        )
        .expect("ConnectEx v4 SYN+data must succeed");
        assert!(res.used_connect_ex);
        assert_eq!(res.bytes_sent, initial.len());

        // Proves SO_UPDATE_CONNECT_CONTEXT succeeded.
        let local = client.local_addr().expect("local_addr after ConnectEx");
        assert_ne!(local.port(), 0);
        assert_eq!(client.peer_addr().expect("peer_addr after ConnectEx"), target);

        client.set_read_timeout(Some(Duration::from_secs(5))).ok();
        let mut echo1 = [0_u8; 6];
        client.read_exact(&mut echo1).expect("read echo 1");
        assert_eq!(&echo1, b"ECHO-1");

        client.write_all(followup).expect("write followup");
        let mut echo2 = [0_u8; 6];
        client.read_exact(&mut echo2).expect("read echo 2");
        assert_eq!(&echo2, b"ECHO-2");

        srv.join().expect("server thread");
    }

    #[test]
    fn windows_connect_ex_ipv4_empty_initial_data_receives_server_banner() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind v4 listener");
        let target = listener.local_addr().expect("listener addr");

        let banner = b"220 SERVER-SPEAKS-FIRST\r\n";
        let srv = thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept");
            conn.write_all(banner).expect("write banner");
        });

        let mut client = create_bound_tfo_client_stream(false);
        let res = connect_windows_tfo_blocking(
            client.as_socket(),
            target,
            &[],
            Instant::now() + Duration::from_secs(5),
            &|| false,
        )
        .expect("ConnectEx v4 empty initial_data must succeed");
        assert!(res.used_connect_ex);
        assert_eq!(res.bytes_sent, 0);
        assert_eq!(client.peer_addr().expect("peer_addr"), target);

        client.set_read_timeout(Some(Duration::from_secs(5))).ok();
        let mut got = vec![0_u8; banner.len()];
        client.read_exact(&mut got).expect("read banner");
        assert_eq!(got.as_slice(), banner);

        srv.join().expect("server thread");
    }

    #[test]
    fn windows_connect_ex_ipv6_loopback_syn_with_data() {
        let Ok(listener) = TcpListener::bind("[::1]:0") else {
            return;
        };
        let target = listener.local_addr().expect("v6 listener addr");

        // Probe whether host policy allows IPv6 loopback TCP connects before asserting ConnectEx.
        let probe_listener = TcpListener::bind("[::1]:0").expect("bind v6 probe");
        let probe_target = probe_listener.local_addr().expect("v6 probe addr");
        // Verify IPv6 WinSockAddrIn6 encoding preserves port, address, flowinfo, and scope_id.
        let scoped_v6 = SocketAddr::V6(std::net::SocketAddrV6::new(
            Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
            443,
            0x0001_2345,
            7,
        ));
        match WinTargetSockAddr::from_socket_addr(scoped_v6) {
            WinTargetSockAddr::V6(sa) => {
                assert_eq!(sa.sin6_family, AF_INET6);
                assert_eq!(u16::from_be(sa.sin6_port), 443);
                assert_eq!(u32::from_be(sa.sin6_flowinfo), 0x0001_2345);
                assert_eq!(sa.sin6_addr, Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1).octets());
                assert_eq!(sa.sin6_scope_id, 7);
            }
            WinTargetSockAddr::V4(_) => panic!("expected V6 WinTargetSockAddr"),
        }
        if TcpStream::connect_timeout(&probe_target, Duration::from_millis(500)).is_err() {
            return;
        }
        drop(probe_listener);

        let initial = b"HELLO-WINDOWS-TFO-V6";
        let srv = thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept v6");
            conn.set_read_timeout(Some(Duration::from_secs(5))).ok();
            let mut got = vec![0_u8; initial.len()];
            conn.read_exact(&mut got).expect("read v6 initial");
            assert_eq!(got.as_slice(), initial);
            conn.write_all(b"OK-V6").expect("write v6 reply");
        });

        let mut client = create_bound_tfo_client_stream(true);
        let res = connect_windows_tfo_blocking(
            client.as_socket(),
            target,
            initial,
            Instant::now() + Duration::from_secs(5),
            &|| false,
        )
        .expect("ConnectEx v6 SYN+data must succeed");
        assert!(res.used_connect_ex);
        assert_eq!(res.bytes_sent, initial.len());
        assert_eq!(client.peer_addr().expect("v6 peer_addr"), target);

        client.set_read_timeout(Some(Duration::from_secs(5))).ok();
        let mut reply = [0_u8; 5];
        client.read_exact(&mut reply).expect("read v6 reply");
        assert_eq!(&reply, b"OK-V6");

        srv.join().expect("v6 server thread");
    }

    #[test]
    fn windows_connect_ex_refused_port_returns_connection_error() {
        // Keep the target bound without listening until the end of the test.
        let reserved = bind_test_tcp_stream(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), true);
        let closed_target = reserved.local_addr().expect("reserved address");

        let client = create_bound_tfo_client_stream(false);
        let err = connect_windows_tfo_blocking(
            client.as_socket(),
            closed_target,
            b"REFUSED",
            Instant::now() + Duration::from_secs(5),
            &|| false,
        )
        .expect_err("ConnectEx to closed port must fail");
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::ConnectionRefused,
            "expected ConnectionRefused for refused port, got {err:?}"
        );
        drop(reserved);
    }

    #[test]
    fn windows_connect_ex_precancel_and_mid_connect_cancel_and_timeout() {
        let reserved = bind_test_tcp_stream(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), true);
        let closed_target = reserved.local_addr().expect("reserved address");

        // 1. Pre-cancelled returns Interrupted immediately.
        let c1 = create_bound_tfo_client_stream(false);
        let err1 = connect_windows_tfo_blocking(
            c1.as_socket(),
            closed_target,
            b"CANCEL-BEFORE",
            Instant::now() + Duration::from_secs(5),
            &|| true,
        )
        .expect_err("pre-cancelled must fail");
        assert_eq!(err1.kind(), std::io::ErrorKind::Interrupted);

        // 2. Expired deadline returns TimedOut immediately.
        let c2 = create_bound_tfo_client_stream(false);
        let err2 = connect_windows_tfo_blocking(
            c2.as_socket(),
            closed_target,
            b"EXPIRED-BEFORE",
            Instant::now(),
            &|| false,
        )
        .expect_err("expired deadline must fail");
        assert_eq!(err2.kind(), std::io::ErrorKind::TimedOut);

        // 3. Mid-connect cancellation exercises CancelIoEx + GetOverlappedResult teardown.
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let cancel_trigger = Arc::clone(&cancel_flag);
        let trigger_thread = thread::spawn(move || {
            thread::sleep(Duration::from_millis(35));
            cancel_trigger.store(true, Ordering::Release);
        });
        let c3 = create_bound_tfo_client_stream(false);
        let started_cancel = Instant::now();
        let err3 = connect_windows_tfo_blocking(
            c3.as_socket(),
            closed_target,
            b"CANCEL-INFLIGHT",
            Instant::now() + Duration::from_secs(5),
            &|| cancel_flag.load(Ordering::Acquire),
        )
        .expect_err("mid-connect cancelled ConnectEx must fail");
        let cancel_elapsed = started_cancel.elapsed();
        trigger_thread.join().expect("trigger thread");
        assert_eq!(
            err3.kind(),
            std::io::ErrorKind::Interrupted,
            "expected Interrupted from mid-connect CancelIoEx, got {err3:?} after {cancel_elapsed:?}"
        );
        assert!(
            cancel_elapsed < Duration::from_secs(3),
            "CancelIoEx took too long: {cancel_elapsed:?}"
        );

        // 4. Mid-connect deadline timeout exercises CancelIoEx + GetOverlappedResult teardown.
        let c4 = create_bound_tfo_client_stream(false);
        let started_timeout = Instant::now();
        let err4 = connect_windows_tfo_blocking(
            c4.as_socket(),
            closed_target,
            b"TIMEOUT-INFLIGHT",
            Instant::now() + Duration::from_millis(45),
            &|| false,
        )
        .expect_err("mid-connect timed-out ConnectEx must fail");
        let timeout_elapsed = started_timeout.elapsed();
        assert_eq!(
            err4.kind(),
            std::io::ErrorKind::TimedOut,
            "expected TimedOut from mid-connect CancelIoEx, got {err4:?} after {timeout_elapsed:?}"
        );
        assert!(
            timeout_elapsed < Duration::from_secs(3),
            "Timeout CancelIoEx took too long: {timeout_elapsed:?}"
        );
        drop(reserved);
    }

    #[test]
    fn windows_connect_ex_unwind_in_is_cancelled_drains_cleanly() {
        use std::sync::atomic::AtomicUsize;

        let reserved = bind_test_tcp_stream(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), true);
        let closed_target = reserved.local_addr().expect("reserved address");

        let calls = AtomicUsize::new(0);
        let client = create_bound_tfo_client_stream(false);
        let unwind_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = connect_windows_tfo_blocking(
                client.as_socket(),
                closed_target,
                b"UNWIND-INFLIGHT-DRAIN",
                Instant::now() + Duration::from_secs(5),
                &|| {
                    // First call is pre-start; second call executes inside
                    // `wait_connect_ex_overlapped` while `ConnectEx` is pending.
                    let n = calls.fetch_add(1, Ordering::AcqRel);
                    assert!(n == 0, "simulated panic inside is_cancelled while ConnectEx pending");
                    false
                },
            );
        }));
        drop(reserved);
        assert!(
            unwind_result.is_err(),
            "expected simulated panic from is_cancelled to unwind cleanly after RAII drain"
        );
        assert!(
            calls.load(Ordering::Acquire) >= 2,
            "is_cancelled should have been invoked inside pending ConnectEx wait loop"
        );
    }
}
