// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! FreeBSD `/dev/tun` + multi-FIB (`SO_SETFIB`, `SIOCGIFFIB`, `sysctlbyname`, `ifaddrs`) FFI.

use std::ffi::{CString, c_char, c_int, c_uint, c_ulong, c_void};
use std::fs::OpenOptions;
use std::io;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

pub use crate::pf_natlook::get_pf_original_dst;

const AF_INET: u8 = 2;
const AF_INET6: u8 = 28;
const SOCK_STREAM: c_int = 1;
const SOCK_DGRAM: c_int = 2;
const SOCK_CLOEXEC: c_int = 0x1000_0000;
const SOL_SOCKET: c_int = 0xffff;
const SO_REUSEADDR: c_int = 0x0004;
const SO_KEEPALIVE: c_int = 0x0008;
const SO_REUSEPORT: c_int = 0x0200;
const SO_SNDBUF: c_int = 0x1001;
const SO_RCVBUF: c_int = 0x1002;
const SO_SETFIB: c_int = 0x1014;
const IPPROTO_IP: c_int = 0;
const IPPROTO_TCP: c_int = 6;
const IPPROTO_IPV6: c_int = 41;
const IPV6_V6ONLY: c_int = 27;
const IP_BINDANY: c_int = 24;
const IP_DONTFRAG: c_int = 67;
const IPV6_DONTFRAG: c_int = 62;
const IPV6_BINDANY: c_int = 64;
const TCP_NODELAY: c_int = 1;
const TCP_MAXSEG: c_int = 2;
const TCP_CONGESTION: c_int = 64;
const TCP_KEEPIDLE: c_int = 256;
const TCP_KEEPINTVL: c_int = 512;
const TCP_FASTOPEN: c_int = 1025;
const MSG_NOSIGNAL: c_int = 0x20000;
const EINPROGRESS: i32 = 36;
const CLOCK_REALTIME: c_int = 0;
const TUNSIFHEAD: c_ulong = 0x8004_7460;
const TUNGIFNAME: c_ulong = 0x4020_745d;
const SIOCGIFMTU: c_ulong = 0xc020_6933;
const SIOCGIFFIB: c_ulong = 0xc020_695c;

const F_GETFD: c_int = 1;
const F_SETFD: c_int = 2;
const F_GETFL: c_int = 3;
const F_SETFL: c_int = 4;
const F_DUPFD_CLOEXEC: c_int = 17;
const FD_CLOEXEC: c_int = 1;
const O_NONBLOCK: c_int = 0x0004;

pub const IFF_UP: u32 = 0x1;
pub const IFF_LOOPBACK: u32 = 0x8;
pub const IFF_POINTOPOINT: u32 = 0x10;

#[repr(C)]
union IfReqData {
    ifru_fib: c_int,
    ifru_mtu: c_int,
    _pad: [u8; 16],
}

#[repr(C)]
struct IfReq {
    ifr_name: [u8; 16],
    ifr_ifru: IfReqData,
}

const _: () = {
    assert!(size_of::<IfReq>() == 32);
    assert!(size_of::<SockaddrIn>() == 16);
    assert!(size_of::<SockaddrIn6>() == 28);
};

#[repr(C)]
#[derive(Clone, Copy)]
struct SockaddrIn {
    len: u8,
    family: u8,
    port: u16,
    addr: u32,
    zero: [u8; 8],
}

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

#[repr(C)]
struct IfAddrs {
    next: *mut IfAddrs,
    name: *mut c_char,
    flags: c_uint,
    addr: *const c_void,
    netmask: *const c_void,
    dstaddr: *const c_void,
    data: *mut c_void,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FreeBsdFibSysctls {
    pub net_fibs: u32,
    pub bind_all_fibs: i32,
    pub my_fibnum: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FreeBsdInterfaceAddress {
    pub addr: IpAddr,
    pub prefix_len: u8,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FreeBsdInterfaceInfo {
    pub index: u32,
    pub name: String,
    pub flags: u32,
    pub addresses: Vec<FreeBsdInterfaceAddress>,
}

impl FreeBsdInterfaceInfo {
    #[must_use]
    pub const fn is_up(&self) -> bool {
        (self.flags & IFF_UP) != 0
    }
}

unsafe extern "C" {
    fn geteuid() -> c_uint;
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn bind(sockfd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
    fn connect(sockfd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
    fn listen(sockfd: c_int, backlog: c_int) -> c_int;
    fn sendto(
        sockfd: c_int,
        buf: *const c_void,
        len: usize,
        flags: c_int,
        dest_addr: *const c_void,
        addrlen: u32,
    ) -> isize;
    fn setsockopt(
        sockfd: c_int,
        level: c_int,
        optname: c_int,
        optval: *const c_void,
        optlen: u32,
    ) -> c_int;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn fdevname_r(fd: c_int, buf: *mut c_char, len: c_int) -> *mut c_char;
    fn sysctlbyname(
        name: *const c_char,
        oldp: *mut c_void,
        oldlenp: *mut usize,
        newp: *const c_void,
        newlen: usize,
    ) -> c_int;
    fn clock_settime(clk_id: c_int, tp: *const RawTimespec) -> c_int;
    fn getpeereid(sockfd: c_int, euid: *mut c_uint, egid: *mut c_uint) -> c_int;
    fn if_nametoindex(ifname: *const c_char) -> c_uint;
    fn getifaddrs(ifap: *mut *mut IfAddrs) -> c_int;
    fn freeifaddrs(ifa: *mut IfAddrs);
}

// FreeBSD keeps 32-bit `time_t` only on i386 (`x86`); every other FreeBSD target uses `i64`.
#[cfg(target_arch = "x86")]
type RawTimeT = i32;
#[cfg(not(target_arch = "x86"))]
type RawTimeT = i64;

#[repr(C)]
struct RawTimespec {
    tv_sec: RawTimeT,
    tv_nsec: std::ffi::c_long,
}

#[must_use]
pub fn effective_uid() -> u32 {
    // SAFETY: `geteuid` is always safe and cannot fail.
    unsafe { geteuid() }
}

/// Sets `FD_CLOEXEC` on `fd`.
///
/// # Errors
/// Returns an OS I/O error if `fcntl(F_GETFD)` or `fcntl(F_SETFD)` fails.
pub fn set_fd_cloexec(fd: RawFd) -> io::Result<()> {
    // SAFETY: `fcntl(F_GETFD)` queries descriptor flags on `fd`.
    let current = unsafe { fcntl(fd, F_GETFD, 0) };
    if current < 0 {
        return Err(io::Error::last_os_error());
    }
    if (current & FD_CLOEXEC) == 0 {
        // SAFETY: `fcntl(F_SETFD)` updates descriptor flags on `fd`.
        if unsafe { fcntl(fd, F_SETFD, current | FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Enables or disables `O_NONBLOCK` on `fd`.
///
/// # Errors
/// Returns an OS I/O error if `fcntl(F_GETFL)` or `fcntl(F_SETFL)` fails.
pub fn set_fd_nonblocking(fd: RawFd, nonblocking: bool) -> io::Result<()> {
    // SAFETY: `fcntl(F_GETFL)` queries file status flags on `fd`.
    let current = unsafe { fcntl(fd, F_GETFL, 0) };
    if current < 0 {
        return Err(io::Error::last_os_error());
    }
    let desired = if nonblocking {
        current | O_NONBLOCK
    } else {
        current & !O_NONBLOCK
    };
    if desired != current {
        // SAFETY: `fcntl(F_SETFL)` updates file status flags on `fd`.
        if unsafe { fcntl(fd, F_SETFL, desired) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Duplicates `raw_fd` with `F_DUPFD_CLOEXEC` starting at `min_fd`.
///
/// # Errors
/// Returns an OS I/O error if `fcntl(F_DUPFD_CLOEXEC)` fails.
pub fn dup_fd_cloexec(raw_fd: RawFd, min_fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: `fcntl(F_DUPFD_CLOEXEC)` returns a new non-negative descriptor or `-1`.
    let duplicated = unsafe { fcntl(raw_fd, F_DUPFD_CLOEXEC, min_fd) };
    if duplicated < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `duplicated >= 0` is a freshly duplicated FD uniquely owned here.
    Ok(unsafe { OwnedFd::from_raw_fd(duplicated) })
}

/// Applies `SO_SETFIB` (`0x1014` on `SOL_SOCKET`). Call before `bind()` / `connect()`.
///
/// # Errors
/// Returns an error if `fib < 0` or `setsockopt(SO_SETFIB)` fails.
pub fn set_socket_fib(fd: RawFd, fib: i32) -> io::Result<()> {
    if fib < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "FreeBSD FIB must be non-negative",
        ));
    }
    set_freebsd_sockopt_int(fd, SOL_SOCKET, SO_SETFIB, fib)
}

/// Validates optional `fib < net.fibs`, applies `SO_SETFIB` before `bind()`, and binds a non-blocking TCP listener.
///
/// # Errors
/// Returns an error if `fib >= net.fibs`, or if `socket`/`setsockopt`/`bind`/`listen` fails.
pub fn bind_freebsd_tcp_listener(
    addr: std::net::SocketAddr,
    fib: Option<u32>,
    backlog: i32,
) -> io::Result<std::net::TcpListener> {
    if let Some(fib_u32) = fib {
        let sysctls = query_freebsd_fib_sysctls()?;
        if fib_u32 >= sysctls.net_fibs {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "FreeBSD routingTable FIB {} exceeds kernel net.fibs={}",
                    fib_u32, sysctls.net_fibs
                ),
            ));
        }
    }
    let domain = if addr.is_ipv6() {
        c_int::from(AF_INET6)
    } else {
        c_int::from(AF_INET)
    };
    // SAFETY: `socket` creates a fresh TCP descriptor with `SOCK_CLOEXEC` atomically.
    let raw = unsafe { socket(domain, SOCK_STREAM | SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw >= 0` is uniquely owned here.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    set_fd_cloexec(fd.as_raw_fd())?;
    set_freebsd_sockopt_int(fd.as_raw_fd(), SOL_SOCKET, SO_REUSEADDR, 1)?;
    if let Some(fib_u32) = fib {
        let fib_i32 = i32::try_from(fib_u32).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "FreeBSD FIB overflows i32")
        })?;
        set_socket_fib(fd.as_raw_fd(), fib_i32)?;
    }
    bind_freebsd_raw_addr(fd.as_raw_fd(), addr)?;
    // SAFETY: `fd` is a bound TCP socket owned by `fd`.
    if unsafe { listen(fd.as_raw_fd(), backlog.max(16)) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let listener = std::net::TcpListener::from(fd);
    listener.set_nonblocking(true)?;
    Ok(listener)
}

/// Queries the peer effective UID of an `AF_UNIX` stream socket via `getpeereid`.
///
/// # Errors
/// Returns an OS I/O error if `getpeereid` fails.
pub fn unix_stream_peer_uid(fd: RawFd) -> io::Result<u32> {
    let mut user_id: c_uint = 0;
    let mut group_id: c_uint = 0;
    // SAFETY: `user_id` and `group_id` are valid writable `c_uint` out-pointers.
    if unsafe { getpeereid(fd, &raw mut user_id, &raw mut group_id) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(user_id)
}

fn set_freebsd_sockopt_int(fd: RawFd, level: c_int, optname: c_int, value: c_int) -> io::Result<()> {
    let len = u32::try_from(size_of::<c_int>()).unwrap_or(4);
    // SAFETY: `value` is an initialized `c_int` readable for `len` bytes.
    let rc = unsafe {
        setsockopt(
            fd,
            level,
            optname,
            (&raw const value).cast::<c_void>(),
            len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn bind_freebsd_raw_addr(fd: RawFd, addr: std::net::SocketAddr) -> io::Result<()> {
    match addr {
        std::net::SocketAddr::V4(v4) => {
            let sa = SockaddrIn {
                len: u8::try_from(size_of::<SockaddrIn>()).unwrap_or(16),
                family: AF_INET,
                port: v4.port().to_be(),
                addr: u32::from(*v4.ip()).to_be(),
                zero: [0; 8],
            };
            let len = u32::try_from(size_of::<SockaddrIn>()).unwrap_or(16);
            // SAFETY: `sa` is a fully initialized `SockaddrIn` of length `len`.
            if unsafe { bind(fd, (&raw const sa).cast::<c_void>(), len) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        std::net::SocketAddr::V6(v6) => {
            let sa = SockaddrIn6 {
                len: u8::try_from(size_of::<SockaddrIn6>()).unwrap_or(28),
                family: AF_INET6,
                port: v6.port().to_be(),
                flowinfo: v6.flowinfo(),
                addr: v6.ip().octets(),
                scope_id: v6.scope_id(),
            };
            let len = u32::try_from(size_of::<SockaddrIn6>()).unwrap_or(28);
            // SAFETY: `sa` is a fully initialized `SockaddrIn6` of length `len`.
            if unsafe { bind(fd, (&raw const sa).cast::<c_void>(), len) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

fn apply_freebsd_tcp_tuning_fd(
    fd: RawFd,
    options: &crate::SocketTuningOptions<'_>,
    warnings: &mut Vec<String>,
) {
    if let Some(nodelay) = options.tcp_no_delay {
        let _ = set_freebsd_sockopt_int(fd, IPPROTO_TCP, TCP_NODELAY, c_int::from(nodelay));
    }
    if let Some((idle, interval)) = options.tcp_keep_alive {
        let _ = set_freebsd_sockopt_int(fd, SOL_SOCKET, SO_KEEPALIVE, 1);
        let idle_i = c_int::try_from(idle.max(1)).unwrap_or(c_int::MAX);
        let int_i = c_int::try_from(interval.max(1)).unwrap_or(c_int::MAX);
        let _ = set_freebsd_sockopt_int(fd, IPPROTO_TCP, TCP_KEEPIDLE, idle_i);
        let _ = set_freebsd_sockopt_int(fd, IPPROTO_TCP, TCP_KEEPINTVL, int_i);
    }
    if options.tcp_fast_open
        && let Err(err) = set_freebsd_sockopt_int(fd, IPPROTO_TCP, TCP_FASTOPEN, 1)
    {
        warnings.push(format!("TCP_FASTOPEN degraded on FreeBSD: {err}"));
    }
    if let Some(cc) = options.tcp_congestion {
        match CString::new(cc) {
            Ok(cname) => {
                let bytes = cname.as_bytes();
                let len = u32::try_from(bytes.len()).unwrap_or(0);
                // SAFETY: `bytes` is a valid readable slice of length `len`.
                let rc = unsafe {
                    setsockopt(
                        fd,
                        IPPROTO_TCP,
                        TCP_CONGESTION,
                        bytes.as_ptr().cast::<c_void>(),
                        len,
                    )
                };
                if rc != 0 {
                    let err = io::Error::last_os_error();
                    warnings.push(format!("TCP_CONGESTION '{cc}' degraded on FreeBSD: {err}"));
                }
            }
            Err(_) => warnings.push("invalid tcpCongestion containing NUL".to_owned()),
        }
    }
    if options.tcp_max_seg > 0 {
        let mss = c_int::try_from(options.tcp_max_seg).unwrap_or(c_int::MAX);
        if let Err(err) = set_freebsd_sockopt_int(fd, IPPROTO_TCP, TCP_MAXSEG, mss) {
            warnings.push(format!("TCP_MAXSEG({mss}) degraded on FreeBSD: {err}"));
        }
    }
}

/// Applies FreeBSD `SocketTuningOptions` (`SO_SETFIB`, `IPV6_V6ONLY`, `IP_DONTFRAG`, TFO, CC, MSS).
///
/// # Errors
/// Returns an error if `bind_interface` is requested (unsupported), `routing_table` is out of range,
/// or a mandatory `setsockopt` fails.
pub fn apply_freebsd_socket_tuning_fd(
    fd: RawFd,
    options: &crate::SocketTuningOptions<'_>,
) -> io::Result<Vec<String>> {
    let mut warnings = Vec::new();
    if let Some(fib) = options.routing_table {
        let fib_u32 = u32::try_from(fib).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "FreeBSD FIB must be non-negative",
            )
        })?;
        let sysctls = query_freebsd_fib_sysctls()?;
        if fib_u32 >= sysctls.net_fibs {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "FreeBSD routingTable FIB {} exceeds kernel net.fibs={}",
                    fib_u32, sysctls.net_fibs
                ),
            ));
        }
        set_socket_fib(fd, fib)?;
    }
    if let Some(iface) = options.bind_interface {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("bindInterface ({iface}) is not supported on FreeBSD"),
        ));
    }
    if options.reuse_addr {
        set_freebsd_sockopt_int(fd, SOL_SOCKET, SO_REUSEADDR, 1)?;
    }
    if options.freebind {
        let (level, opt) = if options.is_ipv6 {
            (IPPROTO_IPV6, IPV6_BINDANY)
        } else {
            (IPPROTO_IP, IP_BINDANY)
        };
        set_freebsd_sockopt_int(fd, level, opt, 1)?;
    }
    if options.reuse_port
        && let Err(err) = set_freebsd_sockopt_int(fd, SOL_SOCKET, SO_REUSEPORT, 1)
    {
        warnings.push(format!("SO_REUSEPORT unsupported on FreeBSD: {err}"));
    }
    if options.is_ipv6 && let Some(v6only) = options.ipv6_only {
        set_freebsd_sockopt_int(fd, IPPROTO_IPV6, IPV6_V6ONLY, c_int::from(v6only))?;
    }
    if options.routing_mark != 0 {
        warnings.push("routingMark is ignored on FreeBSD".to_owned());
    }
    if options.tcp_multi_path {
        warnings.push("tcpMultiPath (MPTCP) is unsupported on FreeBSD; ignored".to_owned());
    }
    if options.tcp_user_timeout_ms > 0 {
        warnings.push("tcpUserTimeoutMs is ignored on FreeBSD".to_owned());
    }
    if options.tcp_window_clamp > 0 {
        warnings.push("tcpWindowClamp is unsupported on FreeBSD; ignored".to_owned());
    }
    if let Some(rx) = options.rx_buffer_bytes.filter(|&v| v > 0) {
        let bytes = c_int::try_from(rx).unwrap_or(c_int::MAX);
        if let Err(err) = set_freebsd_sockopt_int(fd, SOL_SOCKET, SO_RCVBUF, bytes) {
            warnings.push(format!("SO_RCVBUF({bytes}) ignored: {err}"));
        }
    }
    if let Some(tx) = options.tx_buffer_bytes.filter(|&v| v > 0) {
        let bytes = c_int::try_from(tx).unwrap_or(c_int::MAX);
        if let Err(err) = set_freebsd_sockopt_int(fd, SOL_SOCKET, SO_SNDBUF, bytes) {
            warnings.push(format!("SO_SNDBUF({bytes}) ignored: {err}"));
        }
    }
    if !options.is_tcp && options.udp_fragment == Some(false) {
        let (level, opt) = if options.is_ipv6 {
            (IPPROTO_IPV6, IPV6_DONTFRAG)
        } else {
            (IPPROTO_IP, IP_DONTFRAG)
        };
        if let Err(err) = set_freebsd_sockopt_int(fd, level, opt, 1) {
            warnings.push(format!("udpFragment=false unsupported on FreeBSD: {err}"));
        }
    }
    if options.is_tcp {
        apply_freebsd_tcp_tuning_fd(fd, options, &mut warnings);
    }
    Ok(warnings)
}

/// Binds a FreeBSD TCP listener with full `SocketTuningOptions`.
///
/// # Errors
/// Returns an OS I/O error if `socket`, tuning options, `bind`, or `listen` fails.
pub fn bind_freebsd_tcp_listener_tuned(
    addr: std::net::SocketAddr,
    options: &crate::SocketTuningOptions<'_>,
    backlog: i32,
) -> io::Result<(std::net::TcpListener, Vec<String>)> {
    let domain = if addr.is_ipv6() {
        c_int::from(AF_INET6)
    } else {
        c_int::from(AF_INET)
    };
    // SAFETY: `socket` creates a fresh TCP descriptor with `SOCK_CLOEXEC` atomically.
    let raw = unsafe { socket(domain, SOCK_STREAM | SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw >= 0` is uniquely owned here.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    set_fd_cloexec(fd.as_raw_fd())?;
    let warnings = apply_freebsd_socket_tuning_fd(fd.as_raw_fd(), options)?;
    bind_freebsd_raw_addr(fd.as_raw_fd(), addr)?;
    // SAFETY: `fd` is a bound TCP socket owned by `fd`.
    if unsafe { listen(fd.as_raw_fd(), backlog.max(16)) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let listener = std::net::TcpListener::from(fd);
    listener.set_nonblocking(true)?;
    Ok((listener, warnings))
}

/// Binds a FreeBSD UDP listener with full `SocketTuningOptions`.
///
/// # Errors
/// Returns an OS I/O error if `socket`, tuning options, or `bind` fails.
pub fn bind_freebsd_udp_listener_tuned(
    addr: std::net::SocketAddr,
    options: &crate::SocketTuningOptions<'_>,
) -> io::Result<(std::net::UdpSocket, Vec<String>)> {
    let domain = if addr.is_ipv6() {
        c_int::from(AF_INET6)
    } else {
        c_int::from(AF_INET)
    };
    // SAFETY: `socket` creates a fresh UDP descriptor with `SOCK_CLOEXEC` atomically.
    let raw = unsafe { socket(domain, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw >= 0` is uniquely owned here.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    set_fd_cloexec(fd.as_raw_fd())?;
    let warnings = apply_freebsd_socket_tuning_fd(fd.as_raw_fd(), options)?;
    bind_freebsd_raw_addr(fd.as_raw_fd(), addr)?;
    let udp = std::net::UdpSocket::from(fd);
    udp.set_nonblocking(true)?;
    Ok((udp, warnings))
}

enum FreeBsdTargetSockAddr {
    V4(SockaddrIn),
    V6(SockaddrIn6),
}

impl FreeBsdTargetSockAddr {
    fn from_socket_addr(target: std::net::SocketAddr) -> Self {
        match target {
            std::net::SocketAddr::V4(v4) => Self::V4(SockaddrIn {
                len: u8::try_from(size_of::<SockaddrIn>()).unwrap_or(16),
                family: AF_INET,
                port: v4.port().to_be(),
                addr: u32::from(*v4.ip()).to_be(),
                zero: [0; 8],
            }),
            std::net::SocketAddr::V6(v6) => Self::V6(SockaddrIn6 {
                len: u8::try_from(size_of::<SockaddrIn6>()).unwrap_or(28),
                family: AF_INET6,
                port: v6.port().to_be(),
                flowinfo: v6.flowinfo().to_be(),
                addr: v6.ip().octets(),
                scope_id: v6.scope_id(),
            }),
        }
    }

    fn as_ptr_and_len(&self) -> (*const c_void, u32) {
        match self {
            Self::V4(sa) => (
                (&raw const *sa).cast::<c_void>(),
                u32::try_from(size_of::<SockaddrIn>()).unwrap_or(16),
            ),
            Self::V6(sa) => (
                (&raw const *sa).cast::<c_void>(),
                u32::try_from(size_of::<SockaddrIn6>()).unwrap_or(28),
            ),
        }
    }
}

/// Initiates a FreeBSD TCP Fast Open connect via implicit-connect `sendto(MSG_NOSIGNAL)` when
/// `initial_data` is non-empty, or `connect(2)` when empty (matching FreeBSD `tcp(4)` & `tfo-go`).
///
/// # Errors
/// Returns the OS `sendto` / `connect` error (other than `EINPROGRESS`, which maps to `InProgress`).
pub fn connect_freebsd_tfo_fd(
    fd: RawFd,
    target: std::net::SocketAddr,
    initial_data: &[u8],
) -> io::Result<crate::TfoConnectOutcome> {
    let dst = FreeBsdTargetSockAddr::from_socket_addr(target);
    let (dst_ptr, dst_len) = dst.as_ptr_and_len();

    if initial_data.is_empty() {
        // SAFETY: `fd` is a valid TCP socket descriptor and `dst_ptr`/`dst_len` refer to live `dst`.
        let rc = unsafe { connect(fd, dst_ptr, dst_len) };
        if rc == 0 {
            return Ok(crate::TfoConnectOutcome::Connected { bytes_sent: 0 });
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(EINPROGRESS) {
            return Ok(crate::TfoConnectOutcome::InProgress { bytes_sent: 0 });
        }
        return Err(err);
    }

    // SAFETY: `fd` is a valid TCP socket descriptor with `TCP_FASTOPEN` enabled; `initial_data`
    // and `dst` remain live throughout `sendto(2)`.
    let n = unsafe {
        sendto(
            fd,
            initial_data.as_ptr().cast::<c_void>(),
            initial_data.len(),
            MSG_NOSIGNAL,
            dst_ptr,
            dst_len,
        )
    };
    if n >= 0 {
        return Ok(crate::TfoConnectOutcome::InProgress {
            bytes_sent: usize::try_from(n).unwrap_or(0),
        });
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(EINPROGRESS) {
        return Ok(crate::TfoConnectOutcome::InProgress { bytes_sent: 0 });
    }
    Err(err)
}

/// Sets the OS UTC wall clock via `clock_settime(CLOCK_REALTIME, ...)`.
///
/// # Errors
/// Returns an error if `unix_ms` is negative/out of range or `clock_settime` fails.
pub fn set_system_clock_unix_ms(unix_ms: i64) -> io::Result<()> {
    if unix_ms < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "negative unix timestamp unsupported",
        ));
    }
    let tv_sec = RawTimeT::try_from(unix_ms / 1000)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "timestamp overflow"))?;
    let nanos = std::ffi::c_long::try_from((unix_ms % 1000) * 1_000_000)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "nsec overflow"))?;
    let ts = RawTimespec {
        tv_sec,
        tv_nsec: nanos,
    };
    // SAFETY: `ts` is a fully initialized `RawTimespec` passed by const pointer.
    if unsafe { clock_settime(CLOCK_REALTIME, &raw const ts) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Validates `tlsSpoof` decoy parameters and rejects raw decoy injection on FreeBSD (fail-closed).
///
/// # Errors
/// Always returns an error (`Unsupported`, or `InvalidInput` if packet/FIB validation fails).
pub fn inject_freebsd_tcp_spoof_decoy_fd(
    _tcp_fd: RawFd,
    req: &crate::TcpSpoofDecoyRequest<'_>,
) -> io::Result<()> {
    let _ = crate::build_tcp_spoof_packet(
        req.src,
        req.dst,
        req.seq_num,
        req.ack_num,
        req.ttl,
        req.corrupt,
        req.payload,
    )?;
    if let Some(fib) = req.routing_table {
        let fib_u32 = u32::try_from(fib).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "FreeBSD FIB must be non-negative",
            )
        })?;
        let sysctls = query_freebsd_fib_sysctls()?;
        if fib_u32 >= sysctls.net_fibs {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "FreeBSD routingTable FIB {} exceeds kernel net.fibs={}",
                    fib_u32, sysctls.net_fibs
                ),
            ));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "tlsSpoof raw TCP decoy injection is unsupported on FreeBSD (failing closed)",
    ))
}

/// Returns approximate resident memory on FreeBSD (via `getrusage(RUSAGE_SELF)` KiB * 1024).
#[must_use]
pub fn process_rss_bytes() -> Option<u64> {
    #[repr(C)]
    struct TimeVal {
        tv_sec: RawTimeT,
        tv_usec: std::ffi::c_long,
    }
    #[repr(C)]
    struct RUsage {
        ru_utime: TimeVal,
        ru_stime: TimeVal,
        ru_maxrss: std::ffi::c_long,
        _rest: [std::ffi::c_long; 13],
    }
    unsafe extern "C" {
        fn getrusage(who: c_int, usage: *mut RUsage) -> c_int;
    }
    let mut ru = RUsage {
        ru_utime: TimeVal {
            tv_sec: 0,
            tv_usec: 0,
        },
        ru_stime: TimeVal {
            tv_sec: 0,
            tv_usec: 0,
        },
        ru_maxrss: 0,
        _rest: [0; 13],
    };
    // SAFETY: `ru` is a writable `RUsage` matching FreeBSD's `struct rusage` ABI.
    if unsafe { getrusage(0, &raw mut ru) } == 0 && ru.ru_maxrss > 0 {
        u64::try_from(ru.ru_maxrss)
            .ok()
            .map(|kib| kib.saturating_mul(1024))
    } else {
        None
    }
}

/// Counts open FDs via `/dev/fd` on FreeBSD when mounted.
#[must_use]
pub fn process_open_fds() -> Option<u64> {
    let entries = std::fs::read_dir("/dev/fd").ok()?;
    u64::try_from(entries.filter_map(Result::ok).count()).ok()
}

/// Queries the kernel TUN interface name associated with `fd` via `ioctl(TUNGIFNAME)`.
///
/// # Errors
/// Returns an OS I/O error if `fd` is not a FreeBSD `/dev/tun` descriptor or returns an invalid name.
pub fn query_freebsd_tun_ifname(fd: RawFd) -> io::Result<String> {
    let mut ifr = IfReq {
        ifr_name: [0; 16],
        ifr_ifru: IfReqData { _pad: [0; 16] },
    };
    // SAFETY: `ifr` is an initialized 32-byte `struct ifreq` matching FreeBSD's `TUNGIFNAME` ABI.
    if unsafe { ioctl(fd, TUNGIFNAME, &raw mut ifr) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let nul_pos = ifr
        .ifr_name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(ifr.ifr_name.len());
    let name = std::str::from_utf8(&ifr.ifr_name[..nul_pos])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 TUNGIFNAME result"))?;
    if name.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty TUNGIFNAME result",
        ));
    }
    Ok(name.to_owned())
}

/// Opens a FreeBSD `/dev/tun` (or `/dev/tun<N>`) device with `TUNSIFHEAD` enabled.
///
/// # Errors
/// Returns an error if `name` is invalid or opening/configuring the device fails.
pub fn open_freebsd_tun(name: Option<&str>) -> io::Result<(OwnedFd, String)> {
    let dev_path = match name {
        Some(ifname) => {
            let suffix = ifname.strip_prefix("tun").ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "FreeBSD TUN interfaceName must be tun<N>",
                )
            })?;
            if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "FreeBSD TUN interfaceName must be tun<N>",
                ));
            }
            format!("/dev/{ifname}")
        }
        None => "/dev/tun".to_owned(),
    };

    let file = OpenOptions::new().read(true).write(true).open(&dev_path)?;
    let fd = OwnedFd::from(file);
    set_fd_cloexec(fd.as_raw_fd())?;
    let enable_head: c_int = 1;
    // SAFETY: `fd` is an open `/dev/tun` descriptor and `enable_head` is an initialized `c_int`.
    if unsafe { ioctl(fd.as_raw_fd(), TUNSIFHEAD, &raw const enable_head) } < 0 {
        return Err(io::Error::last_os_error());
    }
    set_fd_nonblocking(fd.as_raw_fd(), true)?;
    let assigned = if let Ok(ifname) = query_freebsd_tun_ifname(fd.as_raw_fd()) {
        ifname
    } else {
        let mut name_buf = [0 as c_char; 64];
        let buf_len = c_int::try_from(name_buf.len()).unwrap_or(64);
        // SAFETY: `name_buf` provides `buf_len` writable bytes for `fdevname_r`.
        if unsafe { fdevname_r(fd.as_raw_fd(), name_buf.as_mut_ptr(), buf_len) }.is_null() {
            return Err(io::Error::last_os_error());
        }
        let name_bytes: Vec<u8> = name_buf
            .iter()
            .take_while(|&&c| c != 0)
            .map(|&c| c.to_ne_bytes()[0])
            .collect();
        String::from_utf8(name_bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 tun device name"))?
    };
    Ok((fd, assigned))
}

fn open_freebsd_inet_ioctl_socket() -> io::Result<OwnedFd> {
    // SAFETY: `socket` creates a fresh UDP descriptor with `SOCK_CLOEXEC` atomically.
    let raw = unsafe { socket(c_int::from(AF_INET), SOCK_DGRAM | SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw >= 0` is uniquely owned here.
    let sock = unsafe { OwnedFd::from_raw_fd(raw) };
    set_fd_cloexec(sock.as_raw_fd())?;
    Ok(sock)
}

/// Queries the FIB assigned to a FreeBSD network interface via `SIOCGIFFIB`.
///
/// # Errors
/// Returns an error if `ifname` is invalid or `ioctl(SIOCGIFFIB)` fails.
pub fn get_interface_fib(ifname: &str) -> io::Result<u32> {
    if ifname.is_empty() || ifname.len() >= 16 || ifname.as_bytes().contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid FreeBSD interface name",
        ));
    }
    let sock = open_freebsd_inet_ioctl_socket()?;
    let mut ifr = IfReq {
        ifr_name: [0; 16],
        ifr_ifru: IfReqData { ifru_fib: 0 },
    };
    ifr.ifr_name[..ifname.len()].copy_from_slice(ifname.as_bytes());
    // SAFETY: `sock` is a live `AF_INET` socket and `ifr` is an initialized `IfReq`.
    if unsafe { ioctl(sock.as_raw_fd(), SIOCGIFFIB, &raw mut ifr) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `SIOCGIFFIB` populates `ifr_ifru.ifru_fib`.
    let fib = unsafe { ifr.ifr_ifru.ifru_fib };
    u32::try_from(fib).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "negative if fib"))
}

/// Queries the MTU assigned to a FreeBSD network interface via `SIOCGIFMTU`.
///
/// # Errors
/// Returns an error if `ifname` is invalid or `ioctl(SIOCGIFMTU)` fails.
pub fn get_freebsd_interface_mtu(ifname: &str) -> io::Result<u32> {
    if ifname.is_empty() || ifname.len() >= 16 || ifname.as_bytes().contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid FreeBSD interface name",
        ));
    }
    let sock = open_freebsd_inet_ioctl_socket()?;
    let mut ifr = IfReq {
        ifr_name: [0; 16],
        ifr_ifru: IfReqData { ifru_mtu: 0 },
    };
    ifr.ifr_name[..ifname.len()].copy_from_slice(ifname.as_bytes());
    // SAFETY: `sock` is a live `AF_INET` socket and `ifr` is an initialized 32-byte `IfReq`.
    if unsafe { ioctl(sock.as_raw_fd(), SIOCGIFMTU, &raw mut ifr) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `SIOCGIFMTU` populates `ifr_ifru.ifru_mtu`.
    let mtu = unsafe { ifr.ifr_ifru.ifru_mtu };
    u32::try_from(mtu).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "negative if mtu"))
}

fn read_sysctl_i32(name: &str) -> io::Result<i32> {
    let cname = CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "sysctl name contains NUL"))?;
    let mut val: c_int = 0;
    let mut len = size_of::<c_int>();
    // SAFETY: `cname` is NUL-terminated and `val` is writable for `len` bytes (`size_of::<c_int>()`).
    let rc = unsafe {
        sysctlbyname(
            cname.as_ptr(),
            (&raw mut val).cast::<c_void>(),
            &raw mut len,
            std::ptr::null(),
            0,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len < size_of::<c_int>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short sysctl i32 payload",
        ));
    }
    Ok(val)
}

/// Queries FreeBSD FIB sysctls (`net.fibs`, `net.inet.udp.bind_all_fibs`, `net.my_fibnum`).
///
/// # Errors
/// Returns an OS I/O error if any `sysctlbyname` query fails.
pub fn query_freebsd_fib_sysctls() -> io::Result<FreeBsdFibSysctls> {
    let fibs_i32 = read_sysctl_i32("net.fibs")?;
    let bind_all_fibs = read_sysctl_i32("net.inet.udp.bind_all_fibs")?;
    let my_fibnum_i32 = read_sysctl_i32("net.my_fibnum")?;
    Ok(FreeBsdFibSysctls {
        net_fibs: u32::try_from(fibs_i32).unwrap_or(1),
        bind_all_fibs,
        my_fibnum: u32::try_from(my_fibnum_i32).unwrap_or(0),
    })
}

/// Computes the CIDR prefix length from a FreeBSD `getifaddrs` `ifa_netmask` sockaddr,
/// respecting BSD's truncated `sa_len` encoding so reads never extend past the allocated mask.
///
/// # Safety
/// `mask_ptr` must be a valid non-null `sockaddr` pointer returned by `getifaddrs` with at least
/// `sa_len` (first byte, minimum 1) readable bytes.
unsafe fn freebsd_netmask_prefix_len(mask_ptr: *const c_void, is_ipv4: bool) -> u8 {
    let bytes = mask_ptr.cast::<u8>();
    // SAFETY: Every BSD `sockaddr` begins with a readable `sa_len: u8` byte.
    let sa_len = usize::from(unsafe { *bytes });
    if sa_len < 2 {
        return if is_ipv4 { 32 } else { 128 };
    }
    // SAFETY: `sa_len >= 2`, so byte 1 (`sa_family`) lies within the `sockaddr` allocation.
    let mfam = unsafe { *bytes.add(1) };
    if is_ipv4 && (mfam == AF_INET || mfam == 0) {
        let addr_offset = std::mem::offset_of!(SockaddrIn, addr);
        let mut mask = [0_u8; 4];
        let copy_len = sa_len.saturating_sub(addr_offset).min(mask.len());
        if copy_len > 0 {
            // SAFETY: `addr_offset + copy_len <= sa_len`, so the source range is readable.
            let src = unsafe { std::slice::from_raw_parts(bytes.add(addr_offset), copy_len) };
            mask[..copy_len].copy_from_slice(src);
        }
        return u8::try_from(u32::from_be_bytes(mask).leading_ones()).unwrap_or(32);
    }
    if !is_ipv4 && (mfam == AF_INET6 || mfam == 0) {
        let addr_offset = std::mem::offset_of!(SockaddrIn6, addr);
        let mut mask = [0_u8; 16];
        let copy_len = sa_len.saturating_sub(addr_offset).min(mask.len());
        if copy_len > 0 {
            // SAFETY: `addr_offset + copy_len <= sa_len`, so the source range is readable.
            let src = unsafe { std::slice::from_raw_parts(bytes.add(addr_offset), copy_len) };
            mask[..copy_len].copy_from_slice(src);
        }
        return u8::try_from(u128::from_be_bytes(mask).leading_ones()).unwrap_or(128);
    }
    if is_ipv4 { 32 } else { 128 }
}

/// Enumerates FreeBSD network interfaces and their IPv4/IPv6 addresses via `getifaddrs`.
///
/// # Errors
/// Returns an OS I/O error if `getifaddrs` fails.
pub fn query_freebsd_interfaces() -> io::Result<Vec<FreeBsdInterfaceInfo>> {
    struct FreeGuard(*mut IfAddrs);
    impl Drop for FreeGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `getifaddrs` and is freed once on drop.
                unsafe { freeifaddrs(self.0) };
            }
        }
    }

    let mut raw_head: *mut IfAddrs = std::ptr::null_mut();
    // SAFETY: `raw_head` is a valid out-pointer for `getifaddrs`.
    if unsafe { getifaddrs(&raw mut raw_head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let _guard = FreeGuard(raw_head);
    let mut by_name: std::collections::BTreeMap<String, FreeBsdInterfaceInfo> =
        std::collections::BTreeMap::new();
    let mut cursor = raw_head;
    let mut count = 0usize;
    while !cursor.is_null() {
        count += 1;
        if count > 8192 || !cursor.is_aligned() {
            break;
        }
        // SAFETY: `cursor` is a non-null, aligned node owned by `_guard` for this loop.
        let item = unsafe { &*cursor };
        cursor = item.next;
        if item.name.is_null() {
            continue;
        }
        // SAFETY: `item.name` is a non-null NUL-terminated C string owned by `getifaddrs`.
        let Ok(name) = (unsafe { std::ffi::CStr::from_ptr(item.name) }).to_str() else {
            continue;
        };
        let entry = by_name.entry(name.to_owned()).or_insert_with(|| {
            let cname = CString::new(name).ok();
            let index = cname.as_ref().map_or(0, |c| {
                // SAFETY: `c` is a valid NUL-terminated C string.
                unsafe { if_nametoindex(c.as_ptr()) }
            });
            FreeBsdInterfaceInfo {
                index,
                name: name.to_owned(),
                flags: item.flags,
                addresses: Vec::new(),
            }
        });
        entry.flags |= item.flags;
        if !item.addr.is_null() {
            let addr_bytes = item.addr.cast::<u8>();
            // SAFETY: Every BSD `sockaddr` begins with a readable `sa_len: u8`.
            let sa_len = usize::from(unsafe { *addr_bytes });
            if sa_len < 2 {
                continue;
            }
            // SAFETY: `sa_len >= 2`, so byte 1 (`sa_family`) is readable.
            let family = unsafe { *addr_bytes.add(1) };
            let addr = if family == AF_INET && sa_len >= size_of::<SockaddrIn>() {
                // SAFETY: `sa_len >= size_of::<SockaddrIn>()` and `family == AF_INET`.
                let raw = unsafe { std::ptr::read_unaligned(item.addr.cast::<SockaddrIn>()) };
                Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(raw.addr))))
            } else if family == AF_INET6 && sa_len >= size_of::<SockaddrIn6>() {
                // SAFETY: `sa_len >= size_of::<SockaddrIn6>()` and `family == AF_INET6`.
                let raw = unsafe { std::ptr::read_unaligned(item.addr.cast::<SockaddrIn6>()) };
                Some(IpAddr::V6(Ipv6Addr::from(raw.addr)))
            } else {
                None
            };
            if let Some(ip) = addr {
                let prefix_len = if !item.netmask.is_null() {
                    // SAFETY: `item.netmask` is a non-null `sockaddr` owned by `_guard`.
                    unsafe { freebsd_netmask_prefix_len(item.netmask, ip.is_ipv4()) }
                } else if ip.is_ipv4() {
                    32
                } else {
                    128
                };
                if !entry
                    .addresses
                    .iter()
                    .any(|existing| existing.addr == ip && existing.prefix_len == prefix_len)
                {
                    entry.addresses.push(FreeBsdInterfaceAddress {
                        addr: ip,
                        prefix_len,
                    });
                }
            }
        }
    }
    let mut out: Vec<FreeBsdInterfaceInfo> = by_name.into_values().collect();
    out.sort_by(|a, b| a.index.cmp(&b.index).then_with(|| a.name.cmp(&b.name)));
    Ok(out)
}

fn detect_default_freebsd_route_field(
    fib: Option<u32>,
    ipv6: bool,
    field_prefix: &str,
) -> io::Result<Option<String>> {
    let mut cmd = if let Some(fib_num) = fib {
        let mut c = std::process::Command::new("/usr/sbin/setfib");
        c.args([&fib_num.to_string(), "/sbin/route", "-n", "get"]);
        c
    } else {
        let mut c = std::process::Command::new("/sbin/route");
        c.args(["-n", "get"]);
        c
    };
    if ipv6 {
        cmd.arg("-inet6");
    }
    cmd.arg("default");
    let out = cmd.output()?;
    if !out.status.success() {
        return Ok(None);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(field_prefix) {
            let value = rest.trim();
            if !value.is_empty() {
                return Ok(Some(value.to_owned()));
            }
        }
    }
    Ok(None)
}

/// Queries the default route interface name via `/sbin/route` (optionally under `setfib`).
///
/// # Errors
/// Returns an OS I/O error if running `/sbin/route` or `/usr/sbin/setfib` fails.
pub fn detect_default_freebsd_interface(fib: Option<u32>, ipv6: bool) -> io::Result<Option<String>> {
    detect_default_freebsd_route_field(fib, ipv6, "interface:")
}

/// Queries the default route gateway address via `/sbin/route` (optionally under `setfib`).
///
/// # Errors
/// Returns an OS I/O error if running `/sbin/route` or `/usr/sbin/setfib` fails.
pub fn detect_default_freebsd_gateway(fib: Option<u32>, ipv6: bool) -> io::Result<Option<String>> {
    detect_default_freebsd_route_field(fib, ipv6, "gateway:")
}

pub(crate) fn find_freebsd_socket_process_owner(
    transport: crate::SocketTransport,
    source: std::net::SocketAddr,
    destination: Option<std::net::SocketAddr>,
) -> Option<crate::SocketProcessOwner> {
    freebsd_socket_process::find_socket_process_owner(transport, source, destination)
}

mod freebsd_socket_process {
    use super::{CString, Ipv4Addr, Ipv6Addr, c_char, c_int, c_uint, c_void, sysctlbyname};
    use std::ffi::CStr;
    use std::net::{IpAddr, SocketAddr};

    pub(super) struct Layout {
        head_size: usize,
        tcp_item_size: usize,
        udp_item_size: usize,
        udp_inp_offset: usize,
        port_offset: usize,
        ip_offset: usize,
        vflag_offset: usize,
        socket_offset: usize,
        file_item_size: usize,
        data_offset: usize,
        pid_offset: usize,
        uid_offset: usize,
        type_offset: usize,
    }

    const DTYPE_SOCKET: i16 = 2;

    #[repr(C)]
    struct RawPasswd {
        pw_name: *const c_char,
        _rest: [usize; 16],
    }

    unsafe extern "C" {
        fn sysctl(
            name: *const c_int,
            namelen: c_uint,
            oldp: *mut c_void,
            oldlenp: *mut usize,
            newp: *const c_void,
            newlen: usize,
        ) -> c_int;
        fn getpwuid_r(
            uid: c_uint,
            pwd: *mut RawPasswd,
            buf: *mut c_char,
            buflen: usize,
            result: *mut *mut RawPasswd,
        ) -> c_int;
    }

    fn sysctl_raw(name: &str) -> Option<Vec<u8>> {
        const MAX_SYSCTL_BYTES: usize = 64 * 1024 * 1024;
        let cname = CString::new(name).ok()?;
        let mut len: usize = 0;
        // SAFETY: Sizing query passes null `oldp` and writable `oldlenp` with NUL-terminated `cname`.
        if unsafe {
            sysctlbyname(
                cname.as_ptr(),
                std::ptr::null_mut(),
                &raw mut len,
                std::ptr::null(),
                0,
            )
        } != 0
            || len == 0
            || len > MAX_SYSCTL_BYTES
        {
            return None;
        }
        for _ in 0..3 {
            let alloc_len = len
                .saturating_add(len / 4)
                .clamp(256, MAX_SYSCTL_BYTES);
            let mut buf = vec![0_u8; alloc_len];
            let mut actual = buf.len();
            // SAFETY: `buf` provides `actual` writable bytes for `sysctlbyname`.
            if unsafe {
                sysctlbyname(
                    cname.as_ptr(),
                    buf.as_mut_ptr().cast::<c_void>(),
                    &raw mut actual,
                    std::ptr::null(),
                    0,
                )
            } == 0
            {
                buf.truncate(actual.min(buf.len()));
                return Some(buf);
            }
            len = actual.max(len.saturating_mul(2));
            if len > MAX_SYSCTL_BYTES {
                return None;
            }
        }
        None
    }

    pub(super) fn layout_for_major(major: u32) -> Option<Layout> {
        match major {
            11 if cfg!(target_pointer_width = "64") => Some(Layout {
                head_size: 32,
                tcp_item_size: 1304,
                udp_item_size: 632,
                udp_inp_offset: 8,
                port_offset: 198,
                ip_offset: 228,
                vflag_offset: 116,
                socket_offset: 88,
                file_item_size: 80,
                data_offset: 56,
                pid_offset: 8,
                uid_offset: 12,
                type_offset: 32,
            }),
            12..=15 => Some(Layout {
                head_size: 64,
                tcp_item_size: 744,
                udp_item_size: 400,
                udp_inp_offset: 0,
                port_offset: 254,
                ip_offset: 284,
                vflag_offset: 392,
                socket_offset: 16,
                file_item_size: 128,
                data_offset: 56,
                pid_offset: 8,
                uid_offset: 12,
                type_offset: 32,
            }),
            _ => None,
        }
    }

    fn layout_for_host() -> Option<Layout> {
        let release = sysctl_raw("kern.osrelease")?;
        let text = String::from_utf8_lossy(&release);
        let major = text
            .split('.')
            .next()
            .and_then(|s| s.trim_matches('\0').parse::<u32>().ok())?;
        layout_for_major(major)
    }

    #[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
    enum Rank {
        Exact = 0,
        WildcardUdp = 1,
    }

    pub(super) fn find_socket_process_owner(
        transport: crate::SocketTransport,
        source: SocketAddr,
        _destination: Option<SocketAddr>,
    ) -> Option<crate::SocketProcessOwner> {
        let layout = layout_for_host()?;
        let (mib, item_size, inp_offset) = match transport {
            crate::SocketTransport::Tcp => ("net.inet.tcp.pcblist", layout.tcp_item_size, 8usize),
            crate::SocketTransport::Udp => (
                "net.inet.udp.pcblist",
                layout.udp_item_size,
                layout.udp_inp_offset,
            ),
        };
        let buf = sysctl_raw(mib)?;
        let mut best: Option<(Rank, [u8; 8])> = None;

        let mut offset = layout.head_size;
        while offset.checked_add(item_size).is_some_and(|end| end <= buf.len()) {
            let inp = offset + inp_offset;
            offset += item_size;
            if inp + layout.vflag_offset >= buf.len()
                || inp + layout.port_offset + 2 > buf.len()
                || inp + layout.ip_offset + 4 > buf.len()
                || inp + layout.socket_offset + 8 > buf.len()
            {
                continue;
            }
            let local_port = u16::from_be_bytes([buf[inp + layout.port_offset], buf[inp + layout.port_offset + 1]]);
            if local_port != source.port() {
                continue;
            }
            let vflag = buf[inp + layout.vflag_offset];
            let local_ip = if (vflag & 0x1) != 0 {
                let b = &buf[inp + layout.ip_offset..inp + layout.ip_offset + 4];
                IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3]))
            } else if (vflag & 0x2) != 0 {
                let start = inp.checked_add(layout.ip_offset)?.checked_sub(12)?;
                let b: [u8; 16] = buf[start..start + 16].try_into().ok()?;
                IpAddr::V6(Ipv6Addr::from(b)).to_canonical()
            } else {
                continue;
            };
            let socket_key: [u8; 8] = buf[inp + layout.socket_offset..inp + layout.socket_offset + 8]
                .try_into()
                .ok()?;
            if socket_key == [0_u8; 8] {
                continue;
            }

            let rank = if local_ip == source.ip() {
                Rank::Exact
            } else if matches!(transport, crate::SocketTransport::Udp) && local_ip.is_unspecified() {
                Rank::WildcardUdp
            } else {
                continue;
            };
            if best.is_none_or(|(best_rank, _)| rank < best_rank) {
                best = Some((rank, socket_key));
            }
            if rank == Rank::Exact {
                break;
            }
        }

        let (_, socket_key) = best?;
        let (pid, uid) = find_pid_and_uid_by_socket(&layout, socket_key)?;
        let mut owner = crate::SocketProcessOwner {
            pid: Some(pid),
            os_uid: Some(uid),
            os_user: resolve_username(uid),
            ..Default::default()
        };
        if let Some(path) = pid_exec_path(pid) {
            owner.process_name = crate::extract_process_name(&path, false);
            owner.process_path = Some(path);
        }
        Some(owner)
    }

    fn find_pid_and_uid_by_socket(layout: &Layout, socket_key: [u8; 8]) -> Option<(u32, u32)> {
        let files = sysctl_raw("kern.file")?;
        parse_xfile_pid_and_uid(layout, &files, socket_key)
    }

    pub(super) fn parse_xfile_pid_and_uid(
        layout: &Layout,
        files: &[u8],
        socket_key: [u8; 8],
    ) -> Option<(u32, u32)> {
        if files.is_empty() || !files.len().is_multiple_of(layout.file_item_size) {
            return None;
        }
        let expected_size = u64::try_from(layout.file_item_size).ok()?;
        let mut offset = 0usize;
        while offset
            .checked_add(layout.file_item_size)
            .is_some_and(|end| end <= files.len())
        {
            let record = files.get(offset..offset + layout.file_item_size)?;
            offset += layout.file_item_size;

            let size_bytes: [u8; 8] = record.get(0..8)?.try_into().ok()?;
            if u64::from_ne_bytes(size_bytes) != expected_size {
                return None;
            }
            let type_bytes: [u8; 2] = record
                .get(layout.type_offset..layout.type_offset + 2)?
                .try_into()
                .ok()?;
            if i16::from_ne_bytes(type_bytes) != DTYPE_SOCKET {
                continue;
            }
            if record.get(layout.data_offset..layout.data_offset + 8)? != socket_key.as_slice() {
                continue;
            }
            let pid_bytes: [u8; 4] = record
                .get(layout.pid_offset..layout.pid_offset + 4)?
                .try_into()
                .ok()?;
            let pid = i32::from_ne_bytes(pid_bytes);
            let Ok(pid) = u32::try_from(pid) else {
                continue;
            };
            if pid == 0 {
                continue;
            }
            let uid_bytes: [u8; 4] = record
                .get(layout.uid_offset..layout.uid_offset + 4)?
                .try_into()
                .ok()?;
            let uid = u32::from_ne_bytes(uid_bytes);
            return Some((pid, uid));
        }
        None
    }

    fn pid_exec_path(pid: u32) -> Option<String> {
        let pid_c = c_int::try_from(pid).ok()?;
        let mib: [c_int; 4] = [1, 14, 12, pid_c];
        let mut buf = vec![0_u8; 2048];
        let mut size = buf.len();
        // SAFETY: `mib` has 4 initialized `c_int` components and `buf` has `size` writable bytes.
        if unsafe {
            sysctl(
                mib.as_ptr(),
                4,
                buf.as_mut_ptr().cast::<c_void>(),
                &raw mut size,
                std::ptr::null(),
                0,
            )
        } != 0
            || size <= 1
        {
            return None;
        }
        let slice = &buf[..size.min(buf.len())];
        let path = std::str::from_utf8(slice).ok()?.trim_end_matches('\0');
        (!path.is_empty()).then(|| path.to_owned())
    }

    fn resolve_username(uid: u32) -> Option<String> {
        crate::lookup_passwd_user(uid).or_else(|| {
            let mut pwd = RawPasswd {
                pw_name: std::ptr::null(),
                _rest: [0; 16],
            };
            let mut result: *mut RawPasswd = std::ptr::null_mut();
            let mut buf = vec![0_u8; 4096];
            // SAFETY: `pwd`, `buf`, and `result` are valid writable buffers matching `getpwuid_r` ABI.
            let rc = unsafe {
                getpwuid_r(
                    uid,
                    &raw mut pwd,
                    buf.as_mut_ptr().cast::<c_char>(),
                    buf.len(),
                    &raw mut result,
                )
            };
            if rc == 0 && !result.is_null() && !pwd.pw_name.is_null() {
                // SAFETY: `getpwuid_r` succeeded with non-null `result` and NUL-terminated `pw_name`.
                let name = unsafe { CStr::from_ptr(pwd.pw_name) }.to_str().ok()?;
                return (!name.is_empty()).then(|| name.to_owned());
            }
            None
        })
    }
}

#[cfg(all(test, target_os = "freebsd"))]
mod tests {
    use super::*;

    #[test]
    fn freebsd_queries_sysctls_interfaces_and_tun_device_when_root() {
        let sysctls = query_freebsd_fib_sysctls().expect("query FreeBSD FIB sysctls");
        assert!(sysctls.net_fibs >= 1);

        let ifaces = query_freebsd_interfaces().expect("query FreeBSD interfaces");
        assert!(
            ifaces.iter().any(|iface| iface.name == "lo0"),
            "expected lo0 in interface list: {ifaces:?}"
        );

        if effective_uid() == 0 {
            let (fd, assigned) = open_freebsd_tun(None).expect("open FreeBSD /dev/tun");
            assert!(
                assigned.starts_with("tun")
                    && assigned["tun".len()..].bytes().all(|b| b.is_ascii_digit()),
                "unexpected assigned tun name: {assigned}"
            );
            let fib = get_interface_fib(&assigned).expect("query tun interface FIB");
            assert!(fib < sysctls.net_fibs);
            drop(fd);
            let status = std::process::Command::new("/sbin/ifconfig")
                .args([assigned.as_str(), "destroy"])
                .status()
                .expect("run ifconfig destroy");
            assert!(
                status.success(),
                "ifconfig {assigned} destroy failed: {status}"
            );
        }
    }

    #[test]
    fn parse_xfile_pid_and_uid_handles_zero_and_nonzero_uids_and_rejects_invalid_records() {
        let build_record = |size: usize, xf_size: u64, pid: i32, uid: u32, dtype: i16, key: [u8; 8]| {
            let mut rec = vec![0_u8; size];
            rec[0..8].copy_from_slice(&xf_size.to_ne_bytes());
            rec[8..12].copy_from_slice(&pid.to_ne_bytes());
            rec[12..16].copy_from_slice(&uid.to_ne_bytes());
            rec[32..34].copy_from_slice(&dtype.to_ne_bytes());
            rec[56..64].copy_from_slice(&key);
            rec
        };

        let target_key = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let other_key = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x99];
        let layout_15 = freebsd_socket_process::layout_for_major(15).expect("FreeBSD 15 layout");

        // Skip non-socket descriptor, wrong socket key, and non-positive PIDs, then accept valid UID 0.
        let mut table = Vec::new();
        table.extend(build_record(128, 128, 100, 1000, 1, target_key)); // DTYPE_VNODE
        table.extend(build_record(128, 128, 2222, 2000, 2, other_key)); // valid socket with different xf_data
        table.extend(build_record(128, 128, 0, 1000, 2, target_key)); // pid == 0
        table.extend(build_record(128, 128, -5, 1000, 2, target_key)); // negative pid
        table.extend(build_record(128, 128, 4321, 0, 2, target_key)); // valid root uid 0
        assert_eq!(
            freebsd_socket_process::parse_xfile_pid_and_uid(&layout_15, &table, target_key),
            Some((4321, 0))
        );

        // Non-zero UID matches cleanly.
        let nonzero = build_record(128, 128, 9876, 1001, 2, target_key);
        assert_eq!(
            freebsd_socket_process::parse_xfile_pid_and_uid(&layout_15, &nonzero, target_key),
            Some((9876, 1001))
        );

        // Mismatched xf_size, truncated table, and unknown OS major are rejected.
        let bad_size = build_record(128, 80, 9876, 1001, 2, target_key);
        assert_eq!(
            freebsd_socket_process::parse_xfile_pid_and_uid(&layout_15, &bad_size, target_key),
            None
        );
        assert_eq!(
            freebsd_socket_process::parse_xfile_pid_and_uid(&layout_15, &nonzero[..100], target_key),
            None
        );
        assert!(freebsd_socket_process::layout_for_major(99).is_none());

        // FreeBSD 11 LP64 layout (80-byte record) is supported on 64-bit targets only.
        #[cfg(target_pointer_width = "64")]
        {
            let layout_11 = freebsd_socket_process::layout_for_major(11).expect("FreeBSD 11 LP64 layout");
            let rec_11 = build_record(80, 80, 777, 0, 2, target_key);
            assert_eq!(
                freebsd_socket_process::parse_xfile_pid_and_uid(&layout_11, &rec_11, target_key),
                Some((777, 0))
            );
        }
        #[cfg(not(target_pointer_width = "64"))]
        assert!(freebsd_socket_process::layout_for_major(11).is_none());
    }
}
