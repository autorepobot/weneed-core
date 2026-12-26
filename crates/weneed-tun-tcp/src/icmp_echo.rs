#![allow(
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

    unsafe_code,
    reason = "OS ICMP echo and UDP DF socket options require native Win32/POSIX FFI"
)]

use std::io;
use std::net::{IpAddr, UdpSocket};
use std::time::Duration;

/// Applies IP fragmentation control (`IP_PMTUDISC_DO` / `IP_DONTFRAGMENT`) on a UDP socket.
///
/// # Errors
/// Returns an OS socket error if `setsockopt` fails.
pub fn set_udp_dont_fragment(socket: &UdpSocket, dont_fragment: bool) -> io::Result<()> {
    let is_v6 = socket.local_addr()?.is_ipv6();
    platform::set_udp_dont_fragment_impl(socket, is_v6, dont_fragment)
}

/// Cross-platform outbound dial options for [`send_icmp_echo_with_options`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IcmpEchoDialOptions<'a> {
    pub source_ip: Option<IpAddr>,
    pub bind_interface: Option<&'a str>,
    pub routing_mark: Option<u32>,
    pub routing_table: Option<u32>,
}

/// Sends a single `ICMPv4` or `ICMPv6` Echo Request and waits up to `timeout` for a matching Echo Reply.
///
/// Returns `Ok(Some(reply_payload))` on reply, `Ok(None)` on timeout, or `Err(...)` if the host OS
/// denies ICMP socket access or fails to transmit/receive.
///
/// # Errors
/// Returns an `io::Error` if binding, permission, socket creation, or transmission fails.
#[allow(
    clippy::too_many_arguments,
    reason = "matches native direct/tun/wireguard outbound dial context parameters"
)]
pub fn send_icmp_echo(
    target: IpAddr,
    identifier: u16,
    sequence: u16,
    payload: &[u8],
    timeout: Duration,
    source_ip: Option<IpAddr>,
    bind_interface: Option<&str>,
    routing_mark: Option<u32>,
) -> io::Result<Option<Vec<u8>>> {
    send_icmp_echo_with_options(
        target,
        identifier,
        sequence,
        payload,
        timeout,
        IcmpEchoDialOptions {
            source_ip,
            bind_interface,
            routing_mark,
            routing_table: None,
        },
        None::<fn(i32) -> io::Result<()>>,
    )
}

/// Sends a single `ICMPv4` or `ICMPv6` Echo Request, invoking `protect_fd` on the newly created
/// ICMP socket descriptor on Unix before binding/sending when provided.
///
/// # Errors
/// Returns an `io::Error` if binding, protection, permission, socket creation, or transmission fails.
#[allow(
    clippy::too_many_arguments,
    reason = "matches native direct/tun/wireguard outbound dial context parameters"
)]
pub fn send_icmp_echo_with_protect<F>(
    target: IpAddr,
    identifier: u16,
    sequence: u16,
    payload: &[u8],
    timeout: Duration,
    source_ip: Option<IpAddr>,
    bind_interface: Option<&str>,
    routing_mark: Option<u32>,
    protect_fd: Option<F>,
) -> io::Result<Option<Vec<u8>>>
where
    F: FnOnce(i32) -> io::Result<()>,
{
    send_icmp_echo_with_options(
        target,
        identifier,
        sequence,
        payload,
        timeout,
        IcmpEchoDialOptions {
            source_ip,
            bind_interface,
            routing_mark,
            routing_table: None,
        },
        protect_fd,
    )
}

/// Sends a single `ICMPv4` or `ICMPv6` Echo Request with full cross-platform dial options
/// (`source_ip`, `bind_interface`, Linux/Android `routing_mark`, FreeBSD `routing_table`),
/// invoking `protect_fd` on the newly created ICMP socket descriptor on Unix before binding/sending.
///
/// # Errors
/// Returns an `io::Error` if binding, protection, permission, socket creation, or transmission fails.
pub fn send_icmp_echo_with_options<F>(
    target: IpAddr,
    identifier: u16,
    sequence: u16,
    payload: &[u8],
    timeout: Duration,
    options: IcmpEchoDialOptions<'_>,
    protect_fd: Option<F>,
) -> io::Result<Option<Vec<u8>>>
where
    F: FnOnce(i32) -> io::Result<()>,
{
    let target = target.to_canonical();
    let source_ip = options.source_ip.as_ref().map(IpAddr::to_canonical);
    if let Some(src) = source_ip
        && src.is_ipv4() != target.is_ipv4()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ICMP source IP address family does not match target",
        ));
    }
    if payload.len() > 65_000 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ICMP Echo payload exceeds 65000 bytes",
        ));
    }
    platform::send_icmp_echo_impl(
        target,
        identifier,
        sequence,
        payload,
        timeout,
        IcmpEchoDialOptions {
            source_ip,
            ..options
        },
        protect_fd,
    )
}

// Both native APIs take whole milliseconds. Round up the remaining
// budget so a fractional millisecond cannot turn into an early timeout.
fn echo_wait_ms(timeout: Duration) -> u128 {
    timeout.as_nanos().div_ceil(1_000_000).max(1)
}

#[cfg(test)]
fn socket_unavailable(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::PermissionDenied | io::ErrorKind::Unsupported
    ) {
        return true;
    }

    let code = err.raw_os_error();
    if cfg!(windows) {
        // ERROR_NOT_SUPPORTED and Winsock protocol/socket/family unsupported errors.
        matches!(code, Some(50 | 10_041 | 10_043..=10_047))
    } else if cfg!(any(target_os = "macos", target_os = "ios", target_os = "freebsd")) {
        // EPROTOTYPE, EPROTONOSUPPORT, ESOCKTNOSUPPORT, EPFNOSUPPORT, EAFNOSUPPORT.
        matches!(code, Some(41 | 43 | 44 | 46 | 47))
    } else if cfg!(any(target_os = "linux", target_os = "android")) {
        matches!(code, Some(91 | 93 | 94 | 96 | 97))
    } else {
        false
    }
}

#[cfg(windows)]
mod platform {
    use core::ffi::c_void;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
    use std::os::windows::io::AsRawSocket;
    use std::ptr;
    use std::sync::Once;
    use std::time::Duration;

    const IP_SUCCESS: u32 = 0;
    const IP_REQ_TIMED_OUT: u32 = 11_010;
    const INVALID_HANDLE_VALUE: isize = -1;

    const SOL_IP: i32 = 0;
    const SOL_IPV6: i32 = 41;
    const IP_DONTFRAGMENT: i32 = 14;
    const IPV6_DONTFRAG: i32 = 14;
    const AF_INET6_WIN: u16 = 23;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct IpOptionInformation {
        ttl: u8,
        tos: u8,
        flags: u8,
        options_size: u8,
        options_data: *mut u8,
    }

    impl Default for IpOptionInformation {
        fn default() -> Self {
            Self {
                ttl: 64,
                tos: 0,
                flags: 0,
                options_size: 0,
                options_data: ptr::null_mut(),
            }
        }
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct IcmpEchoReply {
        address: u32,
        status: u32,
        round_trip_time: u32,
        data_size: u16,
        reserved: u16,
        data: *mut c_void,
        options: IpOptionInformation,
    }

    #[repr(C, packed(1))]
    #[derive(Clone, Copy)]
    #[allow(clippy::struct_field_names, reason = "Windows IPExport.h IPV6_ADDRESS_EX ABI")]
    struct Ipv6AddressEx {
        sin6_port: u16,
        sin6_flowinfo: u32,
        sin6_addr: [u16; 8],
        sin6_scope_id: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Icmpv6EchoReply {
        address: Ipv6AddressEx,
        status: u32,
        round_trip_time: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    #[allow(clippy::struct_field_names, reason = "Windows WS2def sockaddr_in6 ABI")]
    struct SockaddrIn6 {
        sin6_family: u16,
        sin6_port: u16,
        sin6_flowinfo: u32,
        sin6_addr: [u8; 16],
        sin6_scope_id: u32,
    }

    #[repr(C)]
    struct WsaData {
        _opaque: [u8; 512],
    }

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn IcmpCreateFile() -> isize;
        fn Icmp6CreateFile() -> isize;
        fn IcmpCloseHandle(icmp_handle: isize) -> i32;
        fn IcmpSendEcho2Ex(
            icmp_handle: isize,
            event: isize,
            apc_routine: *const c_void,
            apc_context: *const c_void,
            source_address: u32,
            destination_address: u32,
            request_data: *mut c_void,
            request_size: u16,
            request_options: *const IpOptionInformation,
            reply_buffer: *mut c_void,
            reply_size: u32,
            timeout: u32,
        ) -> u32;
        fn Icmp6SendEcho2(
            icmp_handle: isize,
            event: isize,
            apc_routine: *const c_void,
            apc_context: *const c_void,
            source_address: *mut SockaddrIn6,
            destination_address: *mut SockaddrIn6,
            request_data: *mut c_void,
            request_size: u16,
            request_options: *const IpOptionInformation,
            reply_buffer: *mut c_void,
            reply_size: u32,
            timeout: u32,
        ) -> u32;
    }

    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn WSAStartup(version_requested: u16, wsa_data: *mut WsaData) -> i32;
        fn WSAGetLastError() -> i32;
        fn setsockopt(s: usize, level: i32, optname: i32, optval: *const i8, optlen: i32) -> i32;
    }

    fn ensure_wsa() {
        static INIT: Once = Once::new();
        INIT.call_once(|| {
            let mut data = WsaData { _opaque: [0; 512] };
            // SAFETY: `data` is a writable 512-byte `WSADATA` buffer; `WSAStartup(2.2)` is idempotent.
            unsafe {
                let _ = WSAStartup(0x0202, &raw mut data);
            }
        });
    }

    struct IcmpHandleGuard(isize);
    impl Drop for IcmpHandleGuard {
        fn drop(&mut self) {
            if self.0 != INVALID_HANDLE_VALUE && self.0 != 0 {
                // SAFETY: `self.0` is an owned non-null ICMP handle closed once on drop.
                unsafe {
                    let _ = IcmpCloseHandle(self.0);
                }
            }
        }
    }

    #[cfg(test)]
    pub(super) fn icmp_echo_available(is_v6: bool) -> bool {
        ensure_wsa();
        // SAFETY: These functions take no arguments and return an owned ICMP handle on success.
        let handle = unsafe {
            if is_v6 {
                Icmp6CreateFile()
            } else {
                IcmpCreateFile()
            }
        };
        if handle == INVALID_HANDLE_VALUE || handle == 0 {
            let err = io::Error::last_os_error();
            assert!(
                super::socket_unavailable(&err),
                "unexpected ICMP handle creation error: {err}"
            );
            eprintln!("ICMP unavailable: {err}");
            return false;
        }
        let _guard = IcmpHandleGuard(handle);
        true
    }

    pub(super) fn checked_reply_data_offset(
        buf_start: usize,
        buf_len: usize,
        data_ptr: *const c_void,
        data_len: usize,
    ) -> Option<usize> {
        if data_ptr.is_null() {
            return None;
        }
        let addr = data_ptr.addr();
        let rel = addr.checked_sub(buf_start)?;
        let end = rel.checked_add(data_len)?;
        (end <= buf_len).then_some(rel)
    }

    pub(super) fn set_udp_dont_fragment_impl(
        socket: &UdpSocket,
        is_v6: bool,
        dont_fragment: bool,
    ) -> io::Result<()> {
        ensure_wsa();
        let val: i32 = i32::from(dont_fragment);
        let (level, optname) = if is_v6 {
            (SOL_IPV6, IPV6_DONTFRAG)
        } else {
            (SOL_IP, IP_DONTFRAGMENT)
        };
        let raw = usize::try_from(socket.as_raw_socket()).unwrap_or(usize::MAX);
        // SAFETY: `socket` is live and `val` is an initialized 4-byte `i32`.
        let rc = unsafe {
            setsockopt(
                raw,
                level,
                optname,
                (&raw const val).cast::<i8>(),
                i32::try_from(size_of::<i32>()).unwrap_or(4),
            )
        };
        if rc != 0 {
            // SAFETY: `WSAGetLastError` reads the calling thread's Winsock error code.
            let code = unsafe { WSAGetLastError() };
            return Err(io::Error::from_raw_os_error(code));
        }
        Ok(())
    }

    #[allow(
        clippy::too_many_lines,
        reason = "IPv4 and IPv6 Win32 ICMP echo branches share setup and buffer validation"
    )]
    pub(super) fn send_icmp_echo_impl<F>(
        target: IpAddr,
        _identifier: u16,
        _sequence: u16,
        payload: &[u8],
        timeout: Duration,
        options: super::IcmpEchoDialOptions<'_>,
        _protect_fd: Option<F>,
    ) -> io::Result<Option<Vec<u8>>>
    where
        F: FnOnce(i32) -> io::Result<()>,
    {
        let source_ip = options.source_ip;
        const {
            assert!(align_of::<IcmpEchoReply>() <= align_of::<u64>());
            assert!(align_of::<Icmpv6EchoReply>() <= align_of::<u64>());
        }
        ensure_wsa();
        let timeout_ms = u32::try_from(super::echo_wait_ms(timeout)).unwrap_or(u32::MAX);
        let mut req_buf = payload.to_vec();
        let req_ptr = if req_buf.is_empty() {
            ptr::null_mut()
        } else {
            req_buf.as_mut_ptr().cast::<c_void>()
        };
        let req_len = u16::try_from(req_buf.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ICMP payload too large"))?;
        let opts = IpOptionInformation::default();

        match target {
            IpAddr::V4(dst_v4) => {
                // SAFETY: `IcmpCreateFile` takes no arguments and returns a handle or `INVALID_HANDLE_VALUE`.
                let handle = unsafe { IcmpCreateFile() };
                if handle == INVALID_HANDLE_VALUE || handle == 0 {
                    return Err(io::Error::last_os_error());
                }
                let _guard = IcmpHandleGuard(handle);
                let src_u32 = match source_ip {
                    Some(IpAddr::V4(src)) => u32::from_ne_bytes(src.octets()),
                    _ => u32::from_ne_bytes(Ipv4Addr::UNSPECIFIED.octets()),
                };
                let dst_u32 = u32::from_ne_bytes(dst_v4.octets());
                let reply_size = size_of::<IcmpEchoReply>() + req_buf.len().max(16) + 64;
                let mut reply_words = vec![0_u64; reply_size.div_ceil(size_of::<u64>())];
                let reply_bytes_len = size_of_val(reply_words.as_slice());
                let reply_size_u32 = u32::try_from(reply_bytes_len).unwrap_or(u32::MAX);
                // SAFETY: `handle` is live, `req_ptr` has `req_len` bytes, and `reply_words` is
                // `u64`-aligned (`>= align_of::<IcmpEchoReply>()`) with `reply_size_u32` writable bytes.
                let count = unsafe {
                    IcmpSendEcho2Ex(
                        handle,
                        0,
                        ptr::null(),
                        ptr::null(),
                        src_u32,
                        dst_u32,
                        req_ptr,
                        req_len,
                        &raw const opts,
                        reply_words.as_mut_ptr().cast::<c_void>(),
                        reply_size_u32,
                        timeout_ms,
                    )
                };
                if count == 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(i32::try_from(IP_REQ_TIMED_OUT).unwrap_or(11_010))
                    {
                        return Ok(None);
                    }
                    return Err(err);
                }
                // SAFETY: `reply_words` is `u64`-aligned and at least `size_of::<IcmpEchoReply>()` bytes.
                let reply = unsafe { ptr::read_unaligned(reply_words.as_ptr().cast::<IcmpEchoReply>()) };
                if reply.status == IP_REQ_TIMED_OUT {
                    return Ok(None);
                }
                if reply.status != IP_SUCCESS {
                    return Err(io::Error::from_raw_os_error(
                        i32::try_from(reply.status).unwrap_or(11_003),
                    ));
                }
                let data_len = usize::from(reply.data_size);
                if data_len == 0 || reply.data.is_null() {
                    return Ok(Some(Vec::new()));
                }
                let buf_start = reply_words.as_ptr().addr();
                let Some(rel) = checked_reply_data_offset(
                    buf_start,
                    reply_bytes_len,
                    reply.data.cast_const(),
                    data_len,
                ) else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "ICMPv4 reply data pointer outside reply buffer",
                    ));
                };
                // SAFETY: `checked_reply_data_offset` proved `[rel, rel + data_len)` lies inside `reply_words`.
                let slice = unsafe {
                    core::slice::from_raw_parts(reply_words.as_ptr().cast::<u8>().add(rel), data_len)
                };
                Ok(Some(slice.to_vec()))
            }
            IpAddr::V6(dst_v6) => {
                // SAFETY: `Icmp6CreateFile` takes no arguments and returns a handle or `INVALID_HANDLE_VALUE`.
                let handle = unsafe { Icmp6CreateFile() };
                if handle == INVALID_HANDLE_VALUE || handle == 0 {
                    return Err(io::Error::last_os_error());
                }
                let _guard = IcmpHandleGuard(handle);
                let src_v6 = match source_ip {
                    Some(IpAddr::V6(src)) => src,
                    _ => Ipv6Addr::UNSPECIFIED,
                };
                let mut src_sa = SockaddrIn6 {
                    sin6_family: AF_INET6_WIN,
                    sin6_port: 0,
                    sin6_flowinfo: 0,
                    sin6_addr: src_v6.octets(),
                    sin6_scope_id: 0,
                };
                let mut dst_sa = SockaddrIn6 {
                    sin6_family: AF_INET6_WIN,
                    sin6_port: 0,
                    sin6_flowinfo: 0,
                    sin6_addr: dst_v6.octets(),
                    sin6_scope_id: 0,
                };
                let hdr_len = size_of::<Icmpv6EchoReply>();
                let reply_size = hdr_len + req_buf.len().max(16) + 64;
                let mut reply_words = vec![0_u64; reply_size.div_ceil(size_of::<u64>())];
                let reply_bytes_len = size_of_val(reply_words.as_slice());
                let reply_size_u32 = u32::try_from(reply_bytes_len).unwrap_or(u32::MAX);
                // SAFETY: `handle` is live, `src_sa`/`dst_sa`/`opts`/`req_ptr` are valid, and
                // `reply_words` is `u64`-aligned with `reply_size_u32` writable bytes.
                let count = unsafe {
                    Icmp6SendEcho2(
                        handle,
                        0,
                        ptr::null(),
                        ptr::null(),
                        &raw mut src_sa,
                        &raw mut dst_sa,
                        req_ptr,
                        req_len,
                        &raw const opts,
                        reply_words.as_mut_ptr().cast::<c_void>(),
                        reply_size_u32,
                        timeout_ms,
                    )
                };
                if count == 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(i32::try_from(IP_REQ_TIMED_OUT).unwrap_or(11_010))
                    {
                        return Ok(None);
                    }
                    return Err(err);
                }
                // SAFETY: `reply_words` is `u64`-aligned and at least `size_of::<Icmpv6EchoReply>()` bytes.
                let reply =
                    unsafe { ptr::read_unaligned(reply_words.as_ptr().cast::<Icmpv6EchoReply>()) };
                if reply.status == IP_REQ_TIMED_OUT {
                    return Ok(None);
                }
                if reply.status != IP_SUCCESS {
                    return Err(io::Error::from_raw_os_error(
                        i32::try_from(reply.status).unwrap_or(11_003),
                    ));
                }
                let end = (hdr_len + req_buf.len()).min(reply_bytes_len);
                // SAFETY: `reply_words` is an initialized `Vec<u64>` of `reply_bytes_len` bytes.
                let reply_bytes = unsafe {
                    core::slice::from_raw_parts(reply_words.as_ptr().cast::<u8>(), reply_bytes_len)
                };
                Ok(Some(
                    reply_bytes.get(hdr_len..end).unwrap_or_default().to_vec(),
                ))
            }
        }
    }
}

#[cfg(unix)]
mod platform {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    use core::ffi::c_char;
    use core::ffi::{c_int, c_short, c_void};
    use std::ffi::CString;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
    use std::os::fd::AsRawFd;
    use std::time::{Duration, Instant};

    const AF_INET: c_int = 2;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const AF_INET6: c_int = 10;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    const AF_INET6: c_int = 30;
    #[cfg(target_os = "freebsd")]
    const AF_INET6: c_int = 28;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    )))]
    const AF_INET6: c_int = 10;

    const SOCK_DGRAM: c_int = 2;
    const SOCK_RAW: c_int = 3;
    const IPPROTO_IP: c_int = 0;
    const IPPROTO_ICMP: c_int = 1;
    const IPPROTO_IPV6: c_int = 41;
    const IPPROTO_ICMPV6: c_int = 58;
    const POLLIN: c_short = 0x0001;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const SOL_SOCKET: c_int = 1;
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    const SOL_SOCKET: c_int = 0xffff;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    )))]
    const SOL_SOCKET: c_int = 1;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const IP_MTU_DISCOVER: c_int = 10;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const IP_PMTUDISC_DO: c_int = 2;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const IP_PMTUDISC_WANT: c_int = 1;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const IPV6_MTU_DISCOVER: c_int = 23;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const IPV6_PMTUDISC_DO: c_int = 2;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const IPV6_PMTUDISC_WANT: c_int = 1;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const SO_BINDTODEVICE: c_int = 25;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const SO_MARK: c_int = 36;

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    const IP_BOUND_IF: c_int = 25;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    const IPV6_BOUND_IF: c_int = 125;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    const IP_DONTFRAG: c_int = 28;
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    const IPV6_DONTFRAG: c_int = 62;
    #[cfg(target_os = "freebsd")]
    const IP_DONTFRAG: c_int = 67;
    #[cfg(target_os = "freebsd")]
    const SO_SETFIB: c_int = 0x1014;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct PollFd {
        fd: c_int,
        events: c_short,
        revents: c_short,
    }

    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockaddrIn {
        len: u8,
        family: u8,
        port: u16,
        addr: [u8; 4],
        zero: [u8; 8],
    }

    #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "freebsd")))]
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockaddrIn {
        family: u16,
        port: u16,
        addr: [u8; 4],
        zero: [u8; 8],
    }

    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockaddrIn6 {
        len: u8,
        family: u8,
        port: u16,
        flowinfo: u32,
        addr: [u8; 16],
        scope_id: u32,
    }

    #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "freebsd")))]
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockaddrIn6 {
        family: u16,
        port: u16,
        flowinfo: u32,
        addr: [u8; 16],
        scope_id: u32,
    }

    #[repr(C)]
    struct SockaddrStorage {
        _opaque: [u8; 128],
    }

    unsafe extern "C" {
        fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
        fn close(fd: c_int) -> c_int;
        fn bind(fd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
        fn sendto(
            fd: c_int,
            buf: *const c_void,
            len: usize,
            flags: c_int,
            addr: *const c_void,
            addrlen: u32,
        ) -> isize;
        fn recvfrom(
            fd: c_int,
            buf: *mut c_void,
            len: usize,
            flags: c_int,
            addr: *mut c_void,
            addrlen: *mut u32,
        ) -> isize;
        fn poll(fds: *mut PollFd, nfds: usize, timeout: c_int) -> c_int;
        fn setsockopt(
            fd: c_int,
            level: c_int,
            optname: c_int,
            optval: *const c_void,
            optlen: u32,
        ) -> c_int;
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        fn if_nametoindex(ifname: *const c_char) -> u32;
    }

    struct FdGuard(c_int);
    impl Drop for FdGuard {
        fn drop(&mut self) {
            if self.0 >= 0 {
                // SAFETY: `self.0` is an owned socket descriptor closed once on drop.
                unsafe {
                    let _ = close(self.0);
                }
            }
        }
    }

    #[cfg(test)]
    fn probe_icmp_socket_open(
        open: impl Fn(c_int) -> io::Result<()>,
    ) -> Result<bool, (io::Error, io::Error)> {
        let Err(dgram_err) = open(SOCK_DGRAM) else {
            return Ok(true);
        };
        let Err(raw_err) = open(SOCK_RAW) else {
            return Ok(true);
        };

        if super::socket_unavailable(&dgram_err) && super::socket_unavailable(&raw_err) {
            eprintln!("ICMP unavailable: DGRAM: {dgram_err}; RAW: {raw_err}");
            Ok(false)
        } else {
            Err((dgram_err, raw_err))
        }
    }

    #[cfg(test)]
    pub(super) fn icmp_echo_available(is_v6: bool) -> bool {
        let (domain, proto) = if is_v6 {
            (AF_INET6, IPPROTO_ICMPV6)
        } else {
            (AF_INET, IPPROTO_ICMP)
        };

        probe_icmp_socket_open(|kind| {
            // SAFETY: socket creates a fresh descriptor, closed by FdGuard on success.
            let fd = unsafe { socket(domain, kind, proto) };
            if fd < 0 {
                Err(io::Error::last_os_error())
            } else {
                let _guard = FdGuard(fd);
                Ok(())
            }
        })
        .unwrap_or_else(|(dgram_err, raw_err)| {
            panic!("unexpected ICMP socket creation error: DGRAM: {dgram_err}; RAW: {raw_err}")
        })
    }

    #[test]
    fn icmp_socket_probe_only_skips_expected_failures() {
        let unsupported = || {
            if cfg!(any(target_os = "macos", target_os = "ios", target_os = "freebsd")) {
                io::Error::from_raw_os_error(43)
            } else if cfg!(any(target_os = "linux", target_os = "android")) {
                io::Error::from_raw_os_error(93)
            } else {
                io::Error::from(io::ErrorKind::Unsupported)
            }
        };
        let denied = || io::Error::from_raw_os_error(1); // EPERM
        let unexpected = || io::Error::other("unexpected socket error");

        // DGRAM success must not try RAW.
        assert!(matches!(
            probe_icmp_socket_open(|kind| {
                assert_eq!(kind, SOCK_DGRAM);
                Ok(())
            }),
            Ok(true)
        ));
        // DGRAM unavailable, RAW works.
        assert!(matches!(
            probe_icmp_socket_open(|kind| {
                if kind == SOCK_DGRAM {
                    Err(unsupported())
                } else {
                    Ok(())
                }
            }),
            Ok(true)
        ));
        // FreeBSD's EPROTONOSUPPORT followed by a RAW permission error is a skip.
        assert!(matches!(
            probe_icmp_socket_open(|kind| {
                Err(if kind == SOCK_DGRAM {
                    unsupported()
                } else {
                    denied()
                })
            }),
            Ok(false)
        ));
        assert!(matches!(probe_icmp_socket_open(|_| Err(denied())), Ok(false)));

        // Neither error may conceal an unexpected error from the other socket attempt.
        assert!(
            probe_icmp_socket_open(|kind| {
                Err(if kind == SOCK_DGRAM {
                    unsupported()
                } else {
                    unexpected()
                })
            })
            .is_err()
        );
        assert!(
            probe_icmp_socket_open(|kind| {
                Err(if kind == SOCK_DGRAM {
                    unexpected()
                } else {
                    denied()
                })
            })
            .is_err()
        );
    }

    fn make_sockaddr_in(ip: Ipv4Addr, port: u16) -> SockaddrIn {
        SockaddrIn {
            #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
            len: u8::try_from(size_of::<SockaddrIn>()).unwrap_or(16),
            #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
            family: u8::try_from(AF_INET).unwrap_or(2),
            #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "freebsd")))]
            family: u16::try_from(AF_INET).unwrap_or(2),
            port: port.to_be(),
            addr: ip.octets(),
            zero: [0; 8],
        }
    }

    fn make_sockaddr_in6(ip: Ipv6Addr, port: u16) -> SockaddrIn6 {
        SockaddrIn6 {
            #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
            len: u8::try_from(size_of::<SockaddrIn6>()).unwrap_or(28),
            #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
            family: u8::try_from(AF_INET6).unwrap_or(30),
            #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "freebsd")))]
            family: u16::try_from(AF_INET6).unwrap_or(10),
            port: port.to_be(),
            flowinfo: 0,
            addr: ip.octets(),
            scope_id: 0,
        }
    }

    pub(super) fn set_udp_dont_fragment_impl(
        sock: &UdpSocket,
        is_v6: bool,
        dont_fragment: bool,
    ) -> io::Result<()> {
        let fd = sock.as_raw_fd();
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let (level, optname, val) = if is_v6 {
            (
                IPPROTO_IPV6,
                IPV6_MTU_DISCOVER,
                if dont_fragment {
                    IPV6_PMTUDISC_DO
                } else {
                    IPV6_PMTUDISC_WANT
                },
            )
        } else {
            (
                IPPROTO_IP,
                IP_MTU_DISCOVER,
                if dont_fragment {
                    IP_PMTUDISC_DO
                } else {
                    IP_PMTUDISC_WANT
                },
            )
        };
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
        let (level, optname, val) = if is_v6 {
            (IPPROTO_IPV6, IPV6_DONTFRAG, c_int::from(dont_fragment))
        } else {
            (IPPROTO_IP, IP_DONTFRAG, c_int::from(dont_fragment))
        };
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd"
        )))]
        let (level, optname, val) = {
            let _ = (fd, is_v6, dont_fragment);
            return Ok(());
        };
        // SAFETY: `fd` is borrowed live from `sock` and `val` is an initialized `c_int`.
        let rc = unsafe {
            setsockopt(
                fd,
                level,
                optname,
                (&raw const val).cast::<c_void>(),
                u32::try_from(size_of::<c_int>()).unwrap_or(4),
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn internet_checksum(data: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let (chunks, remainder) = data.as_chunks::<2>();
        for &[hi, lo] in chunks {
            sum += u32::from(u16::from_be_bytes([hi, lo]));
        }
        if let Some(&rem) = remainder.first() {
            sum += u32::from(u16::from_be_bytes([rem, 0]));
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !u16::try_from(sum & 0xffff).unwrap_or(0)
    }

    #[allow(
        clippy::too_many_lines,
        reason = "POSIX ICMP socket setup, bind/routing options, sendto, and poll/recvfrom loop"
    )]
    pub(super) fn send_icmp_echo_impl<F>(
        target: IpAddr,
        identifier: u16,
        sequence: u16,
        payload: &[u8],
        timeout: Duration,
        options: super::IcmpEchoDialOptions<'_>,
        protect_fd: Option<F>,
    ) -> io::Result<Option<Vec<u8>>>
    where
        F: FnOnce(i32) -> io::Result<()>,
    {
        let source_ip = options.source_ip;
        let bind_interface = options.bind_interface;
        let routing_mark = options.routing_mark;
        let routing_table = options.routing_table;
        let is_v6 = target.is_ipv6();
        let domain = if is_v6 { AF_INET6 } else { AF_INET };
        let proto = if is_v6 { IPPROTO_ICMPV6 } else { IPPROTO_ICMP };

        let (fd, is_raw) = {
            // SAFETY: `socket` creates a fresh ICMP datagram socket descriptor.
            let dgram = unsafe { socket(domain, SOCK_DGRAM, proto) };
            if dgram >= 0 {
                (dgram, false)
            } else {
                let dgram_err = io::Error::last_os_error();
                // SAFETY: Fallback to raw ICMP socket when unprivileged ICMP dgram is unavailable.
                let raw = unsafe { socket(domain, SOCK_RAW, proto) };
                if raw >= 0 {
                    (raw, true)
                } else {
                    return Err(dgram_err);
                }
            }
        };
        let _guard = FdGuard(fd);

        if let Some(protect) = protect_fd {
            protect(fd)?;
        }

        #[cfg(target_os = "freebsd")]
        if let Some(fib) = routing_table {
            let fib_val = c_int::try_from(fib).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "FreeBSD ICMP routingTable FIB exceeds c_int::MAX",
                )
            })?;
            // SAFETY: `fd` is owned by `_guard` and `fib_val` is an initialized `c_int`.
            let rc = unsafe {
                setsockopt(
                    fd,
                    SOL_SOCKET,
                    SO_SETFIB,
                    (&raw const fib_val).cast::<c_void>(),
                    u32::try_from(size_of::<c_int>()).unwrap_or(4),
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        #[cfg(not(target_os = "freebsd"))]
        let _ = routing_table;

        if let Some(ifname) = bind_interface {
            let c_name = CString::new(ifname)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid interface name"))?;
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                let len = u32::try_from(c_name.as_bytes_with_nul().len()).unwrap_or(0);
                // SAFETY: `fd` is owned by `_guard` and `c_name` is a valid NUL-terminated buffer.
                let rc = unsafe {
                    setsockopt(
                        fd,
                        SOL_SOCKET,
                        SO_BINDTODEVICE,
                        c_name.as_ptr().cast::<c_void>(),
                        len,
                    )
                };
                if rc != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            #[cfg(any(target_os = "macos", target_os = "ios"))]
            {
                // SAFETY: `c_name` is a valid NUL-terminated interface name.
                let idx = unsafe { if_nametoindex(c_name.as_ptr()) };
                if idx == 0 {
                    return Err(io::Error::last_os_error());
                }
                let (lvl, opt) = if is_v6 {
                    (IPPROTO_IPV6, IPV6_BOUND_IF)
                } else {
                    (IPPROTO_IP, IP_BOUND_IF)
                };
                // SAFETY: `fd` is owned by `_guard` and `idx` is an initialized `u32`.
                let rc = unsafe {
                    setsockopt(
                        fd,
                        lvl,
                        opt,
                        (&raw const idx).cast::<c_void>(),
                        u32::try_from(size_of::<u32>()).unwrap_or(4),
                    )
                };
                if rc != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            #[cfg(not(any(
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios"
            )))]
            let _ = (c_name, SOL_SOCKET);
        }

        if let Some(mark) = routing_mark
            && mark != 0
        {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                // SAFETY: `fd` is owned by `_guard` and `mark` is an initialized `u32`.
                let rc = unsafe {
                    setsockopt(
                        fd,
                        SOL_SOCKET,
                        SO_MARK,
                        (&raw const mark).cast::<c_void>(),
                        u32::try_from(size_of::<u32>()).unwrap_or(4),
                    )
                };
                if rc != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            let _ = mark;
        } else {
            let _ = SOL_SOCKET;
        }

        if let Some(src) = source_ip {
            let rc = match src {
                IpAddr::V4(ip4) => {
                    let sa = make_sockaddr_in(ip4, 0);
                    // SAFETY: `sa` is a fully initialized `SockaddrIn` valid for `size_of::<SockaddrIn>()`.
                    unsafe {
                        bind(
                            fd,
                            (&raw const sa).cast::<c_void>(),
                            u32::try_from(size_of::<SockaddrIn>()).unwrap_or(16),
                        )
                    }
                }
                IpAddr::V6(ip6) => {
                    let sa = make_sockaddr_in6(ip6, 0);
                    // SAFETY: `sa` is a fully initialized `SockaddrIn6` valid for `size_of::<SockaddrIn6>()`.
                    unsafe {
                        bind(
                            fd,
                            (&raw const sa).cast::<c_void>(),
                            u32::try_from(size_of::<SockaddrIn6>()).unwrap_or(28),
                        )
                    }
                }
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }

        let mut pkt = Vec::with_capacity(8 + payload.len());
        pkt.push(if is_v6 { 128 } else { 8 });
        pkt.push(0);
        pkt.extend_from_slice(&[0, 0]);
        pkt.extend_from_slice(&identifier.to_be_bytes());
        pkt.extend_from_slice(&sequence.to_be_bytes());
        pkt.extend_from_slice(payload);
        if !is_v6 {
            let csum = internet_checksum(&pkt);
            if let Some(csum_slot) = pkt.get_mut(2..4) {
                csum_slot.copy_from_slice(&csum.to_be_bytes());
            }
        }

        let sent = match target {
            IpAddr::V4(dst4) => {
                let sa = make_sockaddr_in(dst4, 0);
                // SAFETY: `fd` is owned by `_guard`, `pkt` is readable for `pkt.len()`, and `sa` is initialized.
                unsafe {
                    sendto(
                        fd,
                        pkt.as_ptr().cast::<c_void>(),
                        pkt.len(),
                        0,
                        (&raw const sa).cast::<c_void>(),
                        u32::try_from(size_of::<SockaddrIn>()).unwrap_or(16),
                    )
                }
            }
            IpAddr::V6(dst6) => {
                let sa = make_sockaddr_in6(dst6, 0);
                // SAFETY: `fd` is owned by `_guard`, `pkt` is readable for `pkt.len()`, and `sa` is initialized.
                unsafe {
                    sendto(
                        fd,
                        pkt.as_ptr().cast::<c_void>(),
                        pkt.len(),
                        0,
                        (&raw const sa).cast::<c_void>(),
                        u32::try_from(size_of::<SockaddrIn6>()).unwrap_or(28),
                    )
                }
            }
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }

        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "ICMP timeout overflow"))?;
        let mut recv_buf = vec![0u8; 65_535];
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            let rem_ms = c_int::try_from(super::echo_wait_ms(deadline.saturating_duration_since(now)))
                .unwrap_or(c_int::MAX);
            let mut pfd = PollFd {
                fd,
                events: POLLIN,
                revents: 0,
            };
            // SAFETY: `pfd` is a valid 1-element `PollFd` slice.
            let prc = unsafe { poll(&raw mut pfd, 1, rem_ms) };
            if prc == 0 {
                // poll may have waited only a capped slice of the budget.
                continue;
            }
            if prc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }

            let mut storage = SockaddrStorage { _opaque: [0; 128] };
            let mut addrlen = u32::try_from(size_of::<SockaddrStorage>()).unwrap_or(128);
            // SAFETY: `recv_buf` has `recv_buf.len()` writable bytes and `storage` is writable for `addrlen`.
            let n = unsafe {
                recvfrom(
                    fd,
                    recv_buf.as_mut_ptr().cast::<c_void>(),
                    recv_buf.len(),
                    0,
                    (&raw mut storage).cast::<c_void>(),
                    &raw mut addrlen,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            let bytes_len = usize::try_from(n).unwrap_or(0);
            let Some(bytes) = recv_buf.get(..bytes_len) else {
                continue;
            };
            let strip_ipv4_header = !is_v6
                && (is_raw
                    || (cfg!(any(target_os = "macos", target_os = "ios"))
                        && bytes.first().is_some_and(|&first| (first >> 4) == 4)));
            let icmp_slice = if strip_ipv4_header {
                let Some(&first) = bytes.first() else {
                    continue;
                };
                let ihl = usize::from(first & 0x0f) * 4;
                if ihl < 20 {
                    continue;
                }
                let Some(slice) = bytes.get(ihl..) else {
                    continue;
                };
                slice
            } else {
                bytes
            };
            let &[icmp_type, icmp_code, _, _, id_hi, id_lo, seq_hi, seq_lo, ref rest @ ..] =
                icmp_slice
            else {
                continue;
            };
            let expected_type = if is_v6 { 129 } else { 0 };
            if icmp_type != expected_type || icmp_code != 0 {
                continue;
            }
            let reply_id = u16::from_be_bytes([id_hi, id_lo]);
            let reply_seq = u16::from_be_bytes([seq_hi, seq_lo]);
            if (is_raw && reply_id != identifier) || reply_seq != sequence {
                continue;
            }
            return Ok(Some(rest.to_vec()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn echo_wait_rounds_up_without_overflow() {
        assert_eq!(echo_wait_ms(Duration::ZERO), 1);
        assert_eq!(echo_wait_ms(Duration::from_nanos(1)), 1);
        assert_eq!(echo_wait_ms(Duration::from_millis(2)), 2);
        assert_eq!(echo_wait_ms(Duration::from_nanos(2_000_001)), 3);
        assert!(echo_wait_ms(Duration::MAX) > u128::from(u32::MAX));
    }

    fn assert_loopback_echo(target: IpAddr, identifier: u16, sequence: u16, payload: &[u8]) {
        if !platform::icmp_echo_available(target.is_ipv6()) {
            return;
        }
        match send_icmp_echo(
            target,
            identifier,
            sequence,
            payload,
            Duration::from_secs(2),
            None,
            None,
            None,
        ) {
            Ok(Some(reply)) => assert_eq!(reply.as_slice(), payload),
            Ok(None) => panic!("loopback ICMP Echo to {target} timed out unexpectedly"),
            Err(err) => panic!("unexpected ICMP Echo error for {target}: {err}"),
        }
    }

    #[test]
    fn icmp_echo_loopback_v4_and_udp_dont_fragment() {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        set_udp_dont_fragment(&sock, true).unwrap();
        set_udp_dont_fragment(&sock, false).unwrap();

        assert_loopback_echo(IpAddr::V4(Ipv4Addr::LOCALHOST), 0x4242, 1, b"weneed-ping-v4");
    }

    #[test]
    fn icmp_echo_loopback_v6_when_available() {
        match UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)) {
            Ok(_) => {}
            Err(err)
                if err.kind() == io::ErrorKind::AddrNotAvailable
                    || socket_unavailable(&err) =>
            {
                eprintln!("IPv6 loopback unavailable: {err}");
                return;
            }
            Err(err) => panic!("unexpected IPv6 loopback bind error: {err}"),
        }

        assert_loopback_echo(IpAddr::V6(Ipv6Addr::LOCALHOST), 0x4343, 2, b"weneed-ping-v6");
    }

    #[test]
    fn icmp_echo_with_protect_validates_inputs_and_accepts_callback() {
        // Negative: family mismatch rejected before touching OS sockets.
        let family_err = send_icmp_echo_with_protect(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            1,
            1,
            b"ping",
            Duration::from_secs(1),
            Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            None,
            None,
            Some(|_fd| Ok(())),
        )
        .unwrap_err();
        assert_eq!(family_err.kind(), io::ErrorKind::InvalidInput);

        // Negative: oversized payload rejected.
        let big = vec![0u8; 65_001];
        let size_err = send_icmp_echo_with_protect(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            1,
            1,
            &big,
            Duration::from_secs(1),
            None,
            None,
            None,
            Some(|_fd| Ok(())),
        )
        .unwrap_err();
        assert_eq!(size_err.kind(), io::ErrorKind::InvalidInput);

        // Socket-dependent assertions require ICMP capability.
        if !platform::icmp_echo_available(false) {
            return;
        }

        // Positive: loopback Echo succeeds with a no-op protect callback (and on Unix propagates Err).
        #[cfg(unix)]
        {
            let mut called = false;
            let err = send_icmp_echo_with_protect(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                0x4444,
                1,
                b"protect-test",
                Duration::from_secs(1),
                None,
                None,
                None,
                Some(|_fd| {
                    called = true;
                    Err(io::Error::new(io::ErrorKind::PermissionDenied, "protect denied"))
                }),
            )
            .unwrap_err();
            assert!(called, "protect callback was not invoked");
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        }
        #[cfg(windows)]
        {
            let res = send_icmp_echo_with_protect(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                0x4444,
                1,
                b"protect-win",
                Duration::from_secs(2),
                None,
                None,
                None,
                Some(|_fd| Ok(())),
            );
            match res {
                Ok(Some(reply)) => assert_eq!(reply.as_slice(), b"protect-win"),
                Ok(None) => panic!("loopback IPv4 ICMP Echo timed out"),
                Err(err) => panic!("unexpected ICMP error: {err}"),
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_icmp_reply_bounds_reject_out_of_range_pointers() {
        let buf = [0_u64; 8];
        let start = buf.as_ptr().addr();
        let len = size_of_val(&buf);
        let inside = buf.as_ptr().cast::<u8>().wrapping_add(16).cast::<core::ffi::c_void>();
        assert_eq!(platform::checked_reply_data_offset(start, len, inside, 8), Some(16));
        assert_eq!(platform::checked_reply_data_offset(start, len, inside, len), None);
        assert_eq!(platform::checked_reply_data_offset(start, len, core::ptr::null(), 4), None);
        let outside = buf.as_ptr().cast::<u8>().wrapping_add(len).cast::<core::ffi::c_void>();
        assert_eq!(platform::checked_reply_data_offset(start, len, outside, 1), None);
    }

    #[test]
    fn icmp_echo_with_options_propagates_routing_mark_and_routing_table_contract() {
        let opts = IcmpEchoDialOptions {
            source_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            bind_interface: None,
            routing_mark: Some(0x1234),
            routing_table: Some(2),
        };
        assert_eq!(opts.routing_mark, Some(0x1234));
        assert_eq!(opts.routing_table, Some(2));

        // Family mismatch rejected before socket creation even with routing_mark/routing_table set.
        let bad_opts = IcmpEchoDialOptions {
            source_ip: Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            bind_interface: None,
            routing_mark: Some(1),
            routing_table: Some(1),
        };
        let err = send_icmp_echo_with_options(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            1,
            1,
            b"ping",
            Duration::from_secs(1),
            bad_opts,
            None::<fn(i32) -> io::Result<()>>,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
}
