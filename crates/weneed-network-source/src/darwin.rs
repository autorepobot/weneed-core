// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! macOS and iOS (`Darwin`) `utun`, `ifaddrs`, default-route, and `IP_BOUND_IF`/`IPV6_BOUND_IF` FFI.

use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_ulong, c_void};
use std::io;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

#[cfg(target_os = "macos")]
pub use crate::pf_natlook::get_pf_original_dst;

const PF_SYSTEM: c_int = 32;
const SOCK_STREAM: c_int = 1;
const SOCK_DGRAM: c_int = 2;
const AF_SYS_CONTROL: u16 = 2;
const SYSPROTO_CONTROL: c_int = 2;
const UTUN_OPT_IFNAME: c_int = 2;
const CTLIOCGINFO: c_ulong = 0xc064_4e03;
const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control\0";

const AF_INET: u8 = 2;
const AF_LINK: u8 = 18;
const AF_INET6: u8 = 30;

const CTL_NET: c_int = 4;
const PF_ROUTE: c_int = 17;
const NET_RT_DUMP: c_int = 1;

const IFNAMSIZ: usize = 16;
const IOC_INOUT: c_ulong = 0xc000_0000;
const SIOCGIFMEDIA: c_ulong =
    IOC_INOUT | ((size_of::<IfMediaReq>() as c_ulong) << 16) | ((b'i' as c_ulong) << 8) | 0x38;
const SIOCGIFFUNCTIONALTYPE: c_ulong = IOC_INOUT
    | ((size_of::<IfReqFunctionalType>() as c_ulong) << 16)
    | ((b'i' as c_ulong) << 8)
    | 0xad;
const SIOCGIFMTU: c_ulong = IOC_INOUT
    | ((size_of::<IfReqMtu>() as c_ulong) << 16)
    | ((b'i' as c_ulong) << 8)
    | 0x33;
const IFM_TMASK: c_int = 0x0000_00e0;
const MAX_RT_DUMP_BYTES: usize = 16 * 1024 * 1024;

const SOL_SOCKET: c_int = 0xffff;
const SO_REUSEADDR: c_int = 0x0004;
const SO_KEEPALIVE: c_int = 0x0008;
const SO_REUSEPORT: c_int = 0x0200;
const SO_SNDBUF: c_int = 0x1001;
const SO_RCVBUF: c_int = 0x1002;
const SO_NWRITE: c_int = 0x1024;

const IPPROTO_IP: c_int = 0;
const IPPROTO_TCP: c_int = 6;
const IPPROTO_IPV6: c_int = 41;
const IP_BOUND_IF: c_int = 25;
const IP_DONTFRAG: c_int = 28;
const IPV6_V6ONLY: c_int = 27;
const IPV6_DONTFRAG: c_int = 62;
const IPV6_BOUND_IF: c_int = 125;

const TCP_NODELAY: c_int = 0x01;
const TCP_MAXSEG: c_int = 0x02;
const TCP_KEEPALIVE: c_int = 0x10;
const TCP_KEEPINTVL: c_int = 0x101;
const TCP_FASTOPEN: c_int = 0x105;
const TCP_FASTOPEN_FORCE_ENABLE: c_int = 0x218;

const SAE_ASSOCID_ANY: u32 = 0;
const CONNECT_DATA_IDEMPOTENT: c_uint = 0x2;
const EINPROGRESS: i32 = 36;

const F_GETFD: c_int = 1;
const F_SETFD: c_int = 2;
const F_GETFL: c_int = 3;
const F_SETFL: c_int = 4;
const F_DUPFD_CLOEXEC: c_int = 67;
const FD_CLOEXEC: c_int = 1;
const O_NONBLOCK: c_int = 0x0004;

pub const IFF_UP: u32 = 0x1;
pub const IFF_LOOPBACK: u32 = 0x8;
pub const IFF_POINTOPOINT: u32 = 0x10;
pub const IFF_RUNNING: u32 = 0x40;

#[repr(C)]
struct CtlInfo {
    ctl_id: u32,
    ctl_name: [u8; 96],
}

#[repr(C)]
struct SockaddrCtl {
    sc_len: u8,
    sc_family: u8,
    ss_sysaddr: u16,
    sc_id: u32,
    sc_unit: u32,
    sc_reserved: [u32; 5],
}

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

// XNU `<net/if.h>` defines `struct ifmediareq` under `#pragma pack(4)` (44 bytes on 64-bit).
#[repr(C, packed(4))]
struct IfMediaReq {
    name: [u8; IFNAMSIZ],
    current: c_int,
    mask: c_int,
    status: c_int,
    active: c_int,
    count: c_int,
    ulist: *mut c_int,
}

#[repr(C)]
struct IfReqFunctionalType {
    ifr_name: [u8; IFNAMSIZ],
    ifr_functional_type: u32,
    _pad: [u8; 12],
}

#[repr(C)]
struct IfReqMtu {
    ifr_name: [u8; IFNAMSIZ],
    ifr_mtu: c_int,
    _pad: [u8; 12],
}

#[repr(C)]
#[allow(
    clippy::struct_field_names,
    reason = "XNU <sys/socket.h> sa_endpoints_t ABI field names"
)]
struct SaEndpoints {
    sae_srcif: c_uint,
    sae_srcaddr: *const c_void,
    sae_srcaddrlen: u32,
    sae_dstaddr: *const c_void,
    sae_dstaddrlen: u32,
}

#[repr(C)]
#[allow(
    clippy::struct_field_names,
    reason = "POSIX struct iovec ABI field names"
)]
struct IoVec {
    iov_base: *const c_void,
    iov_len: usize,
}

const _: () = {
    #[cfg(target_pointer_width = "64")]
    assert!(size_of::<IfMediaReq>() == 44);
    assert!(size_of::<IfReqFunctionalType>() == 32);
    assert!(size_of::<IfReqMtu>() == 32);
    assert!(size_of::<SockaddrIn>() == 16);
    assert!(size_of::<SockaddrIn6>() == 28);
    #[cfg(target_pointer_width = "64")]
    assert!(size_of::<SaEndpoints>() == 40);
    #[cfg(target_pointer_width = "64")]
    assert!(size_of::<IoVec>() == 16);
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DarwinInterfaceAddress {
    pub addr: IpAddr,
    pub prefix_len: u8,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DarwinInterfaceInfo {
    pub index: u32,
    pub name: String,
    pub flags: u32,
    pub ifi_type: u8,
    pub kind: crate::HostInterfaceKind,
    pub addresses: Vec<DarwinInterfaceAddress>,
}

impl DarwinInterfaceInfo {
    #[must_use]
    pub const fn is_up(&self) -> bool {
        (self.flags & IFF_UP) != 0
    }
}

unsafe extern "C" {
    fn geteuid() -> c_uint;
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn bind(sockfd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
    fn listen(sockfd: c_int, backlog: c_int) -> c_int;
    fn connect(sockfd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
    fn connectx(
        socket: c_int,
        endpoints: *const SaEndpoints,
        associd: u32,
        flags: c_uint,
        iov: *const IoVec,
        iovcnt: c_uint,
        len: *mut usize,
        connid: *mut u32,
    ) -> c_int;
    fn setsockopt(
        sockfd: c_int,
        level: c_int,
        optname: c_int,
        optval: *const c_void,
        optlen: u32,
    ) -> c_int;
    fn getsockopt(
        sockfd: c_int,
        level: c_int,
        optname: c_int,
        optval: *mut c_void,
        optlen: *mut u32,
    ) -> c_int;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn sysctl(
        name: *const c_int,
        namelen: c_uint,
        oldp: *mut c_void,
        oldlenp: *mut usize,
        newp: *const c_void,
        newlen: usize,
    ) -> c_int;
    fn if_nametoindex(ifname: *const c_char) -> c_uint;
    fn if_indextoname(ifindex: c_uint, ifname: *mut c_char) -> *mut c_char;
    fn getifaddrs(ifap: *mut *mut IfAddrs) -> c_int;
    fn freeifaddrs(ifa: *mut IfAddrs);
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

/// Resolves a Darwin network interface name to its kernel index via `if_nametoindex`.
///
/// # Errors
/// Returns an error if `name` contains an interior NUL byte or does not exist.
pub fn if_name_to_index(name: &str) -> io::Result<u32> {
    let cname = CString::new(name).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface name contains interior NUL byte",
        )
    })?;
    // SAFETY: `cname` is a valid NUL-terminated C string.
    let index = unsafe { if_nametoindex(cname.as_ptr()) };
    if index == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("unknown Darwin interface: {name}"),
        ));
    }
    Ok(index)
}

/// Binds a Darwin socket to `ifname` via `IP_BOUND_IF` or `IPV6_BOUND_IF`.
///
/// # Errors
/// Returns an error if `ifname` cannot be resolved or `setsockopt` fails.
pub fn bind_darwin_socket_to_interface(
    fd: RawFd,
    ifname: &str,
    is_ipv6: bool,
) -> io::Result<()> {
    let idx = if_name_to_index(ifname)?;
    let val = idx;
    let (level, opt) = if is_ipv6 {
        (IPPROTO_IPV6, IPV6_BOUND_IF)
    } else {
        (IPPROTO_IP, IP_BOUND_IF)
    };
    let len = u32::try_from(size_of::<u32>()).unwrap_or(4);
    // SAFETY: `val` is an initialized `u32` readable for `len` bytes.
    let rc = unsafe { setsockopt(fd, level, opt, (&raw const val).cast::<c_void>(), len) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Queries the Darwin kernel `utun<N>` interface name associated with `fd` via
/// `getsockopt(SYSPROTO_CONTROL, UTUN_OPT_IFNAME)`.
///
/// Returns `Ok(Some(ifname))` when `fd` is a connected kernel `utun` socket, `Ok(None)` when
/// `fd` is a valid non-utun descriptor (`ENOTSOCK` / `EINVAL` / `ENOPROTOOPT` / `EOPNOTSUPP`),
/// and `Err(...)` for other OS errors such as `EBADF`.
///
/// # Errors
/// Returns an OS I/O error if `fd` is invalid or returns a malformed interface name.
pub fn query_utun_ifname(fd: RawFd) -> io::Result<Option<String>> {
    // Darwin `<sys/errno.h>`: EINVAL=22, ENOTSOCK=38, ENOPROTOOPT=42, EPROTONOSUPPORT=43, EOPNOTSUPP=45.
    const DARWIN_NON_UTUN_ERRNOS: [i32; 5] = [22, 38, 42, 43, 45];
    let mut name_buf = [0_u8; 32];
    let mut name_len = u32::try_from(name_buf.len()).unwrap_or(32);
    // SAFETY: `name_buf` provides `name_len` writable bytes for `UTUN_OPT_IFNAME`.
    let rc = unsafe {
        getsockopt(
            fd,
            SYSPROTO_CONTROL,
            UTUN_OPT_IFNAME,
            name_buf.as_mut_ptr().cast::<c_void>(),
            &raw mut name_len,
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if err
            .raw_os_error()
            .is_some_and(|code| DARWIN_NON_UTUN_ERRNOS.contains(&code))
        {
            return Ok(None);
        }
        return Err(err);
    }
    let cstr = CStr::from_bytes_until_nul(&name_buf).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "unterminated utun interface name",
        )
    })?;
    let assigned = cstr
        .to_str()
        .map(str::to_owned)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 utun interface name"))?;
    if assigned.is_empty() {
        return Ok(None);
    }
    Ok(Some(assigned))
}

/// Queries a Darwin network interface's current MTU via `ioctl(SIOCGIFMTU)`.
///
/// # Errors
/// Returns an error if `name` is invalid, creating the ioctl probe socket fails, or `SIOCGIFMTU` fails.
pub fn get_darwin_interface_mtu(name: &str) -> io::Result<u32> {
    let ifr_name = copy_ifname_bytes(name).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Darwin interface name",
        )
    })?;
    let sock = open_darwin_ioctl_probe_socket().ok_or_else(io::Error::last_os_error)?;
    let mut req = IfReqMtu {
        ifr_name,
        ifr_mtu: 0,
        _pad: [0; 12],
    };
    // SAFETY: `sock` is a live `AF_INET`/`SOCK_DGRAM` socket and `req` is an initialized 32-byte
    // `ifreq` matching Darwin's `SIOCGIFMTU` ABI.
    if unsafe { ioctl(sock.as_raw_fd(), SIOCGIFMTU, &raw mut req) } != 0 {
        return Err(io::Error::last_os_error());
    }
    u32::try_from(req.ifr_mtu).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "negative Darwin interface MTU",
        )
    })
}

/// Opens a Darwin kernel `utun` socket and returns `(fd, assigned_ifname)`.
///
/// When `unit` is `Some(n)`, opens `utun<n>` (`sc_unit = n + 1`); otherwise auto-assigns (`sc_unit = 0`).
///
/// # Errors
/// Returns an error if creating, connecting, or querying the `utun` kernel control socket fails.
pub fn open_utun_device(unit: Option<u32>) -> io::Result<(OwnedFd, String)> {
    // SAFETY: `socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL)` creates a fresh kernel control socket.
    let raw = unsafe { socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw >= 0` is uniquely owned here.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    set_fd_cloexec(fd.as_raw_fd())?;

    let mut info = CtlInfo {
        ctl_id: 0,
        ctl_name: [0; 96],
    };
    info.ctl_name[..UTUN_CONTROL_NAME.len()].copy_from_slice(UTUN_CONTROL_NAME);
    // SAFETY: `fd` is a `PF_SYSTEM` control socket and `info` is an initialized `CtlInfo`.
    if unsafe { ioctl(fd.as_raw_fd(), CTLIOCGINFO, &raw mut info) } < 0 {
        return Err(io::Error::last_os_error());
    }

    let sc_unit = match unit {
        Some(n) => n.checked_add(1).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "utun unit overflows u32")
        })?,
        None => 0,
    };
    let addr = SockaddrCtl {
        sc_len: u8::try_from(size_of::<SockaddrCtl>()).unwrap_or(32),
        sc_family: u8::try_from(PF_SYSTEM).unwrap_or(32),
        ss_sysaddr: AF_SYS_CONTROL,
        sc_id: info.ctl_id,
        sc_unit,
        sc_reserved: [0; 5],
    };
    let addr_len = u32::try_from(size_of::<SockaddrCtl>()).unwrap_or(32);
    // SAFETY: `addr` is a fully initialized `SockaddrCtl` of length `addr_len`.
    if unsafe { connect(fd.as_raw_fd(), (&raw const addr).cast::<c_void>(), addr_len) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let assigned = query_utun_ifname(fd.as_raw_fd())?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "connected utun socket returned no UTUN_OPT_IFNAME",
        )
    })?;
    set_fd_nonblocking(fd.as_raw_fd(), true)?;
    Ok((fd, assigned))
}

/// Computes the CIDR prefix length from a Darwin/BSD `getifaddrs` `ifa_netmask` sockaddr,
/// respecting BSD's truncated `sa_len` encoding so reads never extend past the allocated mask.
///
/// # Safety
/// `mask_ptr` must be a valid non-null `sockaddr` pointer returned by `getifaddrs` with at least
/// `sa_len` (first byte, minimum 1) readable bytes.
unsafe fn darwin_netmask_prefix_len(mask_ptr: *const c_void, is_ipv4: bool) -> u8 {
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

fn copy_ifname_bytes(name: &str) -> Option<[u8; IFNAMSIZ]> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() >= IFNAMSIZ || bytes.contains(&0) {
        return None;
    }
    let mut buf = [0_u8; IFNAMSIZ];
    buf[..bytes.len()].copy_from_slice(bytes);
    Some(buf)
}

fn query_darwin_interface_media_type(sock_fd: RawFd, name: &str) -> Option<i32> {
    let if_name = copy_ifname_bytes(name)?;
    let mut req = IfMediaReq {
        name: if_name,
        current: 0,
        mask: 0,
        status: 0,
        active: 0,
        count: 0,
        ulist: std::ptr::null_mut(),
    };
    // SAFETY: `sock_fd` is an open `AF_INET`/`SOCK_DGRAM` socket, `req` is an initialized
    // `IfMediaReq` matching Darwin's `SIOCGIFMEDIA` ABI (`count == 0`, `ulist == NULL`).
    if unsafe { ioctl(sock_fd, SIOCGIFMEDIA, &raw mut req) } != 0 {
        return None;
    }
    let active_media = req.active & IFM_TMASK;
    if active_media != 0 {
        return Some(active_media);
    }
    let current_media = req.current & IFM_TMASK;
    (current_media != 0).then_some(current_media)
}

fn query_darwin_interface_functional_type(sock_fd: RawFd, name: &str) -> Option<u32> {
    let ifr_name = copy_ifname_bytes(name)?;
    let mut req = IfReqFunctionalType {
        ifr_name,
        ifr_functional_type: 0,
        _pad: [0; 12],
    };
    // SAFETY: `sock_fd` is an open `AF_INET`/`SOCK_DGRAM` socket and `req` is an initialized
    // 32-byte `ifreq` matching Darwin's `SIOCGIFFUNCTIONALTYPE` ABI.
    if unsafe { ioctl(sock_fd, SIOCGIFFUNCTIONALTYPE, &raw mut req) } != 0 {
        return None;
    }
    (req.ifr_functional_type != 0).then_some(req.ifr_functional_type)
}

fn open_darwin_ioctl_probe_socket() -> Option<OwnedFd> {
    // SAFETY: `socket(AF_INET, SOCK_DGRAM, 0)` allocates a fresh kernel datagram descriptor.
    let raw = unsafe { socket(c_int::from(AF_INET), SOCK_DGRAM, 0) };
    if raw < 0 {
        return None;
    }
    // SAFETY: `raw >= 0` is uniquely owned here.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let _ = set_fd_cloexec(fd.as_raw_fd());
    Some(fd)
}

fn if_index_to_name(index: u32) -> Option<String> {
    if index == 0 {
        return None;
    }
    let mut buf = [0 as c_char; IFNAMSIZ];
    // SAFETY: `buf` provides `IFNAMSIZ` writable bytes as required by POSIX `if_indextoname`.
    let res = unsafe { if_indextoname(index, buf.as_mut_ptr()) };
    if res.is_null() {
        return None;
    }
    // SAFETY: `if_indextoname` NUL-terminates `buf` when returning non-null.
    let cstr = unsafe { CStr::from_ptr(buf.as_ptr()) };
    let name = cstr.to_str().ok()?;
    (!name.is_empty()).then(|| name.to_owned())
}

fn populate_darwin_interface_kinds(out: &mut [DarwinInterfaceInfo]) {
    let probe_sock = open_darwin_ioctl_probe_socket();
    for info in out {
        let (media_type, functional_type) = probe_sock.as_ref().map_or((None, None), |sock| {
            let fd = sock.as_raw_fd();
            (
                query_darwin_interface_media_type(fd, &info.name),
                query_darwin_interface_functional_type(fd, &info.name),
            )
        });
        info.kind = crate::darwin_parse::classify_darwin_interface_kind(
            &info.name,
            info.ifi_type,
            media_type,
            functional_type,
        );
    }
}

/// Enumerates Darwin network interfaces and their IPv4/IPv6 addresses via `getifaddrs`,
/// classifying interface media type via `if_data.ifi_type`, `SIOCGIFMEDIA`, and
/// `SIOCGIFFUNCTIONALTYPE` instead of hardcoding `en0 == Wifi`.
///
/// # Errors
/// Returns an OS I/O error if `getifaddrs` fails.
pub fn query_darwin_interfaces() -> io::Result<Vec<DarwinInterfaceInfo>> {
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
    let mut by_name: std::collections::BTreeMap<String, DarwinInterfaceInfo> =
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
        let Ok(name) = (unsafe { CStr::from_ptr(item.name) }).to_str() else {
            continue;
        };
        let entry = by_name
            .entry(name.to_owned())
            .or_insert_with(|| DarwinInterfaceInfo {
                index: if_name_to_index(name).unwrap_or(0),
                name: name.to_owned(),
                flags: item.flags,
                ifi_type: 0,
                kind: crate::HostInterfaceKind::Other,
                addresses: Vec::new(),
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
            if family == AF_LINK && !item.data.is_null() {
                // SAFETY: On Darwin `AF_LINK` entries, `ifa_data` points to an initialized
                // `struct if_data` owned by `_guard` whose first byte is `ifi_type: u8`.
                entry.ifi_type = unsafe { *item.data.cast::<u8>() };
                continue;
            }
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
                    unsafe { darwin_netmask_prefix_len(item.netmask, ip.is_ipv4()) }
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
                    entry.addresses.push(DarwinInterfaceAddress {
                        addr: ip,
                        prefix_len,
                    });
                }
            }
        }
    }
    let mut out: Vec<DarwinInterfaceInfo> = by_name.into_values().collect();
    populate_darwin_interface_kinds(&mut out);
    out.sort_by(|a, b| a.index.cmp(&b.index).then_with(|| a.name.cmp(&b.name)));
    Ok(out)
}

fn set_darwin_sockopt_int(fd: RawFd, level: c_int, optname: c_int, value: c_int) -> io::Result<()> {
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

fn bind_darwin_raw_addr(fd: RawFd, addr: std::net::SocketAddr) -> io::Result<()> {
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

/// Applies Darwin (macOS/iOS) `SocketTuningOptions` to a socket descriptor.
///
/// # Errors
/// Returns an error if `freebind` is requested (fail-closed) or a mandatory `setsockopt` fails.
pub fn apply_darwin_socket_tuning_fd(
    fd: RawFd,
    options: &crate::SocketTuningOptions<'_>,
) -> io::Result<Vec<String>> {
    let mut warnings = Vec::new();
    if options.reuse_addr {
        set_darwin_sockopt_int(fd, SOL_SOCKET, SO_REUSEADDR, 1)?;
    }
    if options.reuse_port
        && let Err(err) = set_darwin_sockopt_int(fd, SOL_SOCKET, SO_REUSEPORT, 1)
    {
        warnings.push(format!("SO_REUSEPORT unsupported on Darwin socket: {err}"));
    }
    if options.is_ipv6 && let Some(v6only) = options.ipv6_only {
        set_darwin_sockopt_int(fd, IPPROTO_IPV6, IPV6_V6ONLY, c_int::from(v6only))?;
    }
    if options.freebind {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "freebind is unsupported on macOS/iOS (failing closed)",
        ));
    }
    if let Some(iface) = options.bind_interface {
        bind_darwin_socket_to_interface(fd, iface, options.is_ipv6)?;
    }
    if options.routing_mark != 0 {
        warnings.push("routingMark is ignored on macOS/iOS".to_owned());
    }
    if options.tcp_multi_path {
        warnings.push("tcpMultiPath (MPTCP socket protocol) is unsupported via this socket path on Darwin; ignored".to_owned());
    }
    if let Some(cc) = options.tcp_congestion {
        warnings.push(format!("tcpCongestion ({cc}) is unsupported on Darwin; ignored"));
    }
    if options.tcp_user_timeout_ms > 0 {
        warnings.push("tcpUserTimeoutMs is ignored on macOS/iOS".to_owned());
    }
    if options.tcp_window_clamp > 0 {
        warnings.push("tcpWindowClamp is unsupported on macOS/iOS; ignored".to_owned());
    }
    if let Some(rx) = options.rx_buffer_bytes.filter(|&v| v > 0) {
        let bytes = c_int::try_from(rx).unwrap_or(c_int::MAX);
        if let Err(err) = set_darwin_sockopt_int(fd, SOL_SOCKET, SO_RCVBUF, bytes) {
            warnings.push(format!("SO_RCVBUF({bytes}) ignored: {err}"));
        }
    }
    if let Some(tx) = options.tx_buffer_bytes.filter(|&v| v > 0) {
        let bytes = c_int::try_from(tx).unwrap_or(c_int::MAX);
        if let Err(err) = set_darwin_sockopt_int(fd, SOL_SOCKET, SO_SNDBUF, bytes) {
            warnings.push(format!("SO_SNDBUF({bytes}) ignored: {err}"));
        }
    }
    if !options.is_tcp && options.udp_fragment == Some(false) {
        let (level, opt) = if options.is_ipv6 {
            (IPPROTO_IPV6, IPV6_DONTFRAG)
        } else {
            (IPPROTO_IP, IP_DONTFRAG)
        };
        if let Err(err) = set_darwin_sockopt_int(fd, level, opt, 1) {
            warnings.push(format!("udpFragment=false unsupported on Darwin: {err}"));
        }
    }
    if options.is_tcp {
        if let Some(nodelay) = options.tcp_no_delay {
            let _ = set_darwin_sockopt_int(fd, IPPROTO_TCP, TCP_NODELAY, c_int::from(nodelay));
        }
        if let Some((idle, interval)) = options.tcp_keep_alive {
            let idle_i = c_int::try_from(idle.max(1)).unwrap_or(c_int::MAX);
            let int_i = c_int::try_from(interval.max(1)).unwrap_or(c_int::MAX);
            for (level, option, value, name) in [
                (SOL_SOCKET, SO_KEEPALIVE, 1, "SO_KEEPALIVE"),
                (IPPROTO_TCP, TCP_KEEPALIVE, idle_i, "TCP_KEEPALIVE"),
                (IPPROTO_TCP, TCP_KEEPINTVL, int_i, "TCP_KEEPINTVL"),
            ] {
                if let Err(err) = set_darwin_sockopt_int(fd, level, option, value) {
                    warnings.push(format!("{name}({value}) degraded: {err}"));
                }
            }
        }
        if options.tcp_fast_open
            && let Err(err) = set_darwin_sockopt_int(fd, IPPROTO_TCP, TCP_FASTOPEN_FORCE_ENABLE, 1)
        {
            warnings.push(format!(
                "TCP_FASTOPEN_FORCE_ENABLE degraded on Darwin: {err}"
            ));
        }
        if options.tcp_max_seg > 0 {
            let mss = c_int::try_from(options.tcp_max_seg).unwrap_or(c_int::MAX);
            if let Err(err) = set_darwin_sockopt_int(fd, IPPROTO_TCP, TCP_MAXSEG, mss) {
                warnings.push(format!("TCP_MAXSEG({mss}) degraded on Darwin: {err}"));
            }
        }
    }
    Ok(warnings)
}

/// Binds a Darwin TCP listener with full `SocketTuningOptions`.
///
/// # Errors
/// Returns an OS I/O error if `socket`, tuning options, `bind`, or `listen` fails.
pub fn bind_darwin_tcp_listener_tuned(
    addr: std::net::SocketAddr,
    options: &crate::SocketTuningOptions<'_>,
    backlog: i32,
) -> io::Result<(std::net::TcpListener, Vec<String>)> {
    let domain = if addr.is_ipv6() {
        c_int::from(AF_INET6)
    } else {
        c_int::from(AF_INET)
    };
    // SAFETY: `socket` creates a fresh kernel TCP socket descriptor.
    let raw = unsafe { socket(domain, SOCK_STREAM, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw >= 0` is uniquely owned here.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    set_fd_cloexec(fd.as_raw_fd())?;
    let mut warnings = apply_darwin_socket_tuning_fd(fd.as_raw_fd(), options)?;
    if !options.is_tcp
        && options.tcp_fast_open
        && let Err(err) =
            set_darwin_sockopt_int(fd.as_raw_fd(), IPPROTO_TCP, TCP_FASTOPEN_FORCE_ENABLE, 1)
    {
        warnings.push(format!(
            "TCP_FASTOPEN_FORCE_ENABLE degraded on Darwin: {err}"
        ));
    }
    bind_darwin_raw_addr(fd.as_raw_fd(), addr)?;
    // SAFETY: `fd` is a bound TCP socket owned by `fd`.
    if unsafe { listen(fd.as_raw_fd(), backlog.max(16)) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if options.tcp_fast_open
        && let Err(err) = set_darwin_sockopt_int(fd.as_raw_fd(), IPPROTO_TCP, TCP_FASTOPEN, 1)
    {
        warnings.push(format!("TCP_FASTOPEN degraded on Darwin: {err}"));
    }
    let listener = std::net::TcpListener::from(fd);
    listener.set_nonblocking(true)?;
    Ok((listener, warnings))
}

/// Binds a Darwin UDP listener with full `SocketTuningOptions`.
///
/// # Errors
/// Returns an OS I/O error if `socket`, tuning options, or `bind` fails.
pub fn bind_darwin_udp_listener_tuned(
    addr: std::net::SocketAddr,
    options: &crate::SocketTuningOptions<'_>,
) -> io::Result<(std::net::UdpSocket, Vec<String>)> {
    let domain = if addr.is_ipv6() {
        c_int::from(AF_INET6)
    } else {
        c_int::from(AF_INET)
    };
    // SAFETY: `socket` creates a fresh kernel UDP socket descriptor.
    let raw = unsafe { socket(domain, SOCK_DGRAM, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw >= 0` is uniquely owned here.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    set_fd_cloexec(fd.as_raw_fd())?;
    let warnings = apply_darwin_socket_tuning_fd(fd.as_raw_fd(), options)?;
    bind_darwin_raw_addr(fd.as_raw_fd(), addr)?;
    let udp = std::net::UdpSocket::from(fd);
    udp.set_nonblocking(true)?;
    Ok((udp, warnings))
}

enum DarwinTargetSockAddr {
    V4(SockaddrIn),
    V6(SockaddrIn6),
}

impl DarwinTargetSockAddr {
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

/// Initiates a Darwin `connectx(2)` TCP Fast Open connection with optional `initial_data`
/// (`CONNECT_DATA_IDEMPOTENT` when non-empty; plain `connectx` when empty).
///
/// # Errors
/// Returns the OS `connectx` error (other than `EINPROGRESS`, which maps to `InProgress`).
pub fn connect_darwin_tfo_fd(
    fd: RawFd,
    target: std::net::SocketAddr,
    initial_data: &[u8],
) -> io::Result<crate::TfoConnectOutcome> {
    let dst = DarwinTargetSockAddr::from_socket_addr(target);
    let (dst_ptr, dst_len) = dst.as_ptr_and_len();
    let endpoints = SaEndpoints {
        sae_srcif: 0,
        sae_srcaddr: std::ptr::null(),
        sae_srcaddrlen: 0,
        sae_dstaddr: dst_ptr,
        sae_dstaddrlen: dst_len,
    };

    let (rc, sent) = if initial_data.is_empty() {
        // SAFETY: `fd` is a valid TCP socket descriptor and `endpoints` points to the live
        // `dst` sockaddr for the duration of this synchronous `connectx` syscall.
        let rc = unsafe {
            connectx(
                fd,
                &raw const endpoints,
                SAE_ASSOCID_ANY,
                0,
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        (rc, 0_usize)
    } else {
        let iov = IoVec {
            iov_base: initial_data.as_ptr().cast::<c_void>(),
            iov_len: initial_data.len(),
        };
        let mut sent: usize = 0;
        // SAFETY: `fd` is a valid TCP socket descriptor; `endpoints` (referencing live `dst`),
        // `iov` (referencing live `initial_data`), and writable `&raw mut sent` remain valid
        // throughout `connectx`.
        let rc = unsafe {
            connectx(
                fd,
                &raw const endpoints,
                SAE_ASSOCID_ANY,
                CONNECT_DATA_IDEMPOTENT,
                &raw const iov,
                1,
                &raw mut sent,
                std::ptr::null_mut(),
            )
        };
        (rc, sent)
    };

    if rc == 0 {
        return Ok(crate::TfoConnectOutcome::Connected { bytes_sent: sent });
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(EINPROGRESS) {
        return Ok(crate::TfoConnectOutcome::InProgress { bytes_sent: sent });
    }
    Err(err)
}

/// Queries unsent bytes queued in the Darwin TCP send buffer via `SO_NWRITE`.
#[must_use]
pub fn darwin_socket_nwrite_bytes(fd: RawFd) -> Option<u32> {
    let mut unsent: c_int = 0;
    let mut len = u32::try_from(size_of::<c_int>()).unwrap_or(4);
    // SAFETY: `unsent` is writable for `len` bytes (`size_of::<c_int>()`) and `len` is in/out.
    let rc = unsafe {
        getsockopt(
            fd,
            SOL_SOCKET,
            SO_NWRITE,
            (&raw mut unsent).cast::<c_void>(),
            &raw mut len,
        )
    };
    (rc == 0 && usize::try_from(len).is_ok_and(|n| n >= size_of::<c_int>()) && unsent >= 0)
        .then(|| unsent.cast_unsigned())
}

/// Validates and rejects `tlsSpoof` raw decoy injection on macOS/iOS (fail-closed).
///
/// # Errors
/// Always returns `Unsupported` after validating the packet parameters and optional interface.
pub fn inject_darwin_tcp_spoof_decoy_fd(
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
    if let Some(iface) = req.bind_interface {
        let _ = if_name_to_index(iface)?;
    }
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "tlsSpoof raw TCP decoy injection is unsupported on macOS/iOS (failing closed)",
    ))
}

fn fetch_darwin_rt_dump(ipv6: bool) -> io::Result<Vec<u8>> {
    let family = if ipv6 {
        c_int::from(AF_INET6)
    } else {
        c_int::from(AF_INET)
    };
    let mib: [c_int; 6] = [CTL_NET, PF_ROUTE, 0, family, NET_RT_DUMP, 0];
    let namelen = u32::try_from(mib.len()).unwrap_or(6);
    for _ in 0..4 {
        let mut needed: usize = 0;
        // SAFETY: Sizing `sysctl` query with `oldp = NULL` and writable `&raw mut needed`.
        if unsafe {
            sysctl(
                mib.as_ptr(),
                namelen,
                std::ptr::null_mut(),
                &raw mut needed,
                std::ptr::null(),
                0,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        if needed == 0 {
            return Ok(Vec::new());
        }
        if needed > MAX_RT_DUMP_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Darwin NET_RT_DUMP buffer exceeds 16MiB safety cap",
            ));
        }
        let mut buf = vec![0_u8; needed];
        let mut actual = buf.len();
        // SAFETY: `buf` provides `actual` writable bytes for `sysctl(NET_RT_DUMP)`.
        let rc = unsafe {
            sysctl(
                mib.as_ptr(),
                namelen,
                buf.as_mut_ptr().cast::<c_void>(),
                &raw mut actual,
                std::ptr::null(),
                0,
            )
        };
        if rc == 0 {
            buf.truncate(actual.min(buf.len()));
            return Ok(buf);
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(12) {
            // `ENOMEM`: routing table grew between sizing and fetch; retry bounded.
            continue;
        }
        return Err(err);
    }
    Err(io::Error::other(
        "Darwin NET_RT_DUMP routing table changed during bounded retries",
    ))
}

fn detect_default_darwin_interface_sysctl(ipv6: bool) -> io::Result<Option<String>> {
    let dump = fetch_darwin_rt_dump(ipv6)?;
    let Some(if_index) = crate::darwin_parse::parse_darwin_rt_dump_default_ifindex(&dump, ipv6)
    else {
        return Ok(None);
    };
    Ok(if_index_to_name(if_index))
}

#[cfg(target_os = "macos")]
fn detect_default_darwin_interface_route_cli(ipv6: bool) -> io::Result<Option<String>> {
    let mut cmd = std::process::Command::new("/sbin/route");
    cmd.args(["-n", "get"]);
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
        if let Some(rest) = trimmed.strip_prefix("interface:") {
            let name = rest.trim();
            if !name.is_empty() {
                return Ok(Some(name.to_owned()));
            }
        }
    }
    Ok(None)
}

/// Queries the real default route interface name on macOS and iOS via `sysctl(NET_RT_DUMP)`
/// (no subprocesses, no hardcoded `"en0"`), with `/sbin/route` fallback on macOS only if
/// `sysctl` returns no match or fails.
///
/// # Errors
/// Returns an OS I/O error if querying the kernel routing table fails.
pub fn detect_default_darwin_interface(ipv6: bool) -> io::Result<Option<String>> {
    match detect_default_darwin_interface_sysctl(ipv6) {
        Ok(Some(name)) => Ok(Some(name)),
        #[cfg(target_os = "macos")]
        Ok(None) | Err(_) => detect_default_darwin_interface_route_cli(ipv6),
        #[cfg(not(target_os = "macos"))]
        other => other,
    }
}

#[cfg(target_os = "ios")]
pub(crate) fn find_darwin_socket_process_owner(
    _transport: crate::SocketTransport,
    _source: std::net::SocketAddr,
    _destination: Option<std::net::SocketAddr>,
) -> Option<crate::SocketProcessOwner> {
    None
}

#[cfg(target_os = "macos")]
pub(crate) fn find_darwin_socket_process_owner(
    transport: crate::SocketTransport,
    source: std::net::SocketAddr,
    destination: Option<std::net::SocketAddr>,
) -> Option<crate::SocketProcessOwner> {
    macos_socket_process::find_socket_process_owner(transport, source, destination)
}

#[cfg(target_os = "macos")]
mod macos_socket_process {
    use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_void};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    const XINPGEN_SIZE: usize = 24;
    const XSOCKET_OFFSET: usize = 104;
    const XINPCB_FOREIGN_PORT: usize = 16;
    const XINPCB_LOCAL_PORT: usize = 18;
    const XINPCB_VFLAG: usize = 44;
    const XINPCB_FOREIGN_ADDR: usize = 48;
    const XINPCB_LOCAL_ADDR: usize = 64;
    const XINPCB_IPV4_ADDR: usize = 12;
    const XSOCKET_UID: usize = 64;
    const XSOCKET_LAST_PID: usize = 68;
    const TCP_EXTRA_STRUCT_SIZE: usize = 208;

    #[repr(C)]
    struct RawPasswd {
        pw_name: *const c_char,
        _rest: [usize; 16],
    }

    unsafe extern "C" {
        fn sysctlbyname(
            name: *const c_char,
            oldp: *mut c_void,
            oldlenp: *mut usize,
            newp: *const c_void,
            newlen: usize,
        ) -> c_int;
        fn proc_pidpath(pid: c_int, buffer: *mut c_void, buffersize: u32) -> c_int;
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

    fn xnu_struct_size() -> usize {
        let Some(raw) = sysctl_raw("kern.osrelease") else {
            return 408;
        };
        let text = String::from_utf8_lossy(&raw);
        let major = text
            .split('.')
            .next()
            .and_then(|s| s.trim_matches('\0').parse::<u32>().ok())
            .unwrap_or(22);
        if major >= 22 { 408 } else { 384 }
    }

    #[derive(Clone, Copy)]
    struct Entry {
        local_ip: IpAddr,
        remote_ip: IpAddr,
        local_port: u16,
        remote_port: u16,
        pid: u32,
        uid: u32,
    }

    #[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
    enum Rank {
        Exact = 0,
        LocalOnly = 1,
        WildcardUdp = 2,
    }

    pub(super) fn find_socket_process_owner(
        transport: crate::SocketTransport,
        source: SocketAddr,
        destination: Option<SocketAddr>,
    ) -> Option<crate::SocketProcessOwner> {
        let base_size = xnu_struct_size();
        let (mib, item_size) = match transport {
            crate::SocketTransport::Tcp => ("net.inet.tcp.pcblist_n", base_size + TCP_EXTRA_STRUCT_SIZE),
            crate::SocketTransport::Udp => ("net.inet.udp.pcblist_n", base_size),
        };
        let buf = sysctl_raw(mib)?;
        let so_min_len = base_size.checked_sub(XSOCKET_OFFSET)?;
        let mut best: Option<(Rank, Entry)> = None;

        let mut offset = XINPGEN_SIZE;
        while offset.checked_add(item_size).is_some_and(|end| end <= buf.len()) {
            let inp = &buf[offset..offset + XSOCKET_OFFSET];
            let so = &buf[offset + XSOCKET_OFFSET..offset + XSOCKET_OFFSET + so_min_len];
            offset += item_size;

            let vflag = inp[XINPCB_VFLAG];
            let (remote_ip, local_ip) = if (vflag & 0x1) != 0 {
                let r = &inp[XINPCB_FOREIGN_ADDR + XINPCB_IPV4_ADDR..][..4];
                let l = &inp[XINPCB_LOCAL_ADDR + XINPCB_IPV4_ADDR..][..4];
                (
                    IpAddr::V4(Ipv4Addr::new(r[0], r[1], r[2], r[3])),
                    IpAddr::V4(Ipv4Addr::new(l[0], l[1], l[2], l[3])),
                )
            } else if (vflag & 0x2) != 0 {
                let r: [u8; 16] = inp[XINPCB_FOREIGN_ADDR..XINPCB_FOREIGN_ADDR + 16].try_into().ok()?;
                let l: [u8; 16] = inp[XINPCB_LOCAL_ADDR..XINPCB_LOCAL_ADDR + 16].try_into().ok()?;
                (
                    IpAddr::V6(Ipv6Addr::from(r)).to_canonical(),
                    IpAddr::V6(Ipv6Addr::from(l)).to_canonical(),
                )
            } else {
                continue;
            };

            let remote_port = u16::from_be_bytes([inp[XINPCB_FOREIGN_PORT], inp[XINPCB_FOREIGN_PORT + 1]]);
            let local_port = u16::from_be_bytes([inp[XINPCB_LOCAL_PORT], inp[XINPCB_LOCAL_PORT + 1]]);
            if local_port != source.port() {
                continue;
            }
            let uid = u32::from_ne_bytes(so[XSOCKET_UID..XSOCKET_UID + 4].try_into().ok()?);
            let pid = u32::from_ne_bytes(so[XSOCKET_LAST_PID..XSOCKET_LAST_PID + 4].try_into().ok()?);

            let rank = if local_ip == source.ip() {
                if let Some(dst) = destination {
                    if remote_ip == dst.ip() && remote_port == dst.port() {
                        Rank::Exact
                    } else if matches!(transport, crate::SocketTransport::Udp) {
                        Rank::LocalOnly
                    } else {
                        continue;
                    }
                } else {
                    Rank::LocalOnly
                }
            } else if matches!(transport, crate::SocketTransport::Udp) && local_ip.is_unspecified() {
                Rank::WildcardUdp
            } else {
                continue;
            };

            let entry = Entry {
                local_ip,
                remote_ip,
                local_port,
                remote_port,
                pid,
                uid,
            };
            if best.is_none_or(|(best_rank, _)| rank < best_rank) {
                best = Some((rank, entry));
            }
            if rank == Rank::Exact {
                break;
            }
        }

        let (_, entry) = best?;
        let _ = (entry.local_ip, entry.remote_ip, entry.local_port, entry.remote_port);
        let mut owner = crate::SocketProcessOwner {
            pid: (entry.pid > 0).then_some(entry.pid),
            os_uid: Some(entry.uid),
            os_user: resolve_username(entry.uid),
            ..Default::default()
        };
        if entry.pid > 0
            && let Some(path) = pid_exec_path(entry.pid)
        {
            owner.process_name = crate::extract_process_name(&path, false);
            owner.process_path = Some(path);
        }
        Some(owner)
    }

    fn pid_exec_path(pid: u32) -> Option<String> {
        let pid = i32::try_from(pid).ok()?;
        let mut buf = vec![0_u8; 4096];
        let cap = u32::try_from(buf.len()).ok()?;
        // SAFETY: `buf` provides `cap` writable bytes for `proc_pidpath`.
        let written = unsafe { proc_pidpath(pid, buf.as_mut_ptr().cast::<c_void>(), cap) };
        if written <= 0 {
            return None;
        }
        let slice = &buf[..usize::try_from(written).ok()?.min(buf.len())];
        let path = std::str::from_utf8(slice).ok()?.trim_end_matches('\0');
        (!path.is_empty()).then(|| path.to_owned())
    }

    fn resolve_username(uid: u32) -> Option<String> {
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
            if !name.is_empty() {
                return Some(name.to_owned());
            }
        }
        crate::lookup_passwd_user(uid)
    }
}

const CLOCK_REALTIME: c_int = 0;

#[cfg(target_pointer_width = "64")]
type RawTimeT = i64;
#[cfg(target_pointer_width = "32")]
type RawTimeT = std::ffi::c_long;

#[repr(C)]
struct RawTimespec {
    tv_sec: RawTimeT,
    tv_nsec: std::ffi::c_long,
}

unsafe extern "C" {
    fn clock_settime(clk_id: c_int, tp: *const RawTimespec) -> c_int;
    fn getpeereid(sockfd: c_int, euid: *mut c_uint, egid: *mut c_uint) -> c_int;
}

/// Queries peer effective UID on an `AF_UNIX` stream socket via `getpeereid`.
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

/// Returns approximate process memory on Darwin via `getrusage(RUSAGE_SELF)` (`ru_maxrss` is bytes on XNU).
#[must_use]
pub fn process_rss_bytes() -> Option<u64> {
    #[repr(C)]
    struct TimeVal {
        tv_sec: RawTimeT,
        tv_usec: i32,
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
    // SAFETY: `ru` is a writable `RUsage` matching Darwin's `struct rusage` ABI.
    if unsafe { getrusage(0, &raw mut ru) } == 0 && ru.ru_maxrss > 0 {
        u64::try_from(ru.ru_maxrss).ok()
    } else {
        None
    }
}

/// Counts open FDs via `/dev/fd` on Darwin.
#[must_use]
pub fn process_open_fds() -> Option<u64> {
    let mut entries = std::fs::read_dir("/dev/fd").ok()?;
    if cfg!(target_os = "ios") {
        return u64::try_from(entries.filter_map(Result::ok).count()).ok();
    }
    // The directory iterator holds one FD of its own while enumerating.
    entries
        .try_fold(0_u64, |n, entry| entry.and(Ok(n + 1)))
        .ok()?
        .checked_sub(1)
}

/// Enumerates DER-encoded system & admin/user trusted anchor certificates via macOS Security.framework.
///
/// # Errors
/// Returns an error if `SecTrustCopyAnchorCertificates` fails.
#[cfg(target_os = "macos")]
pub fn load_macos_system_root_certs() -> io::Result<Vec<Vec<u8>>> {
    const MAX_ANCHORS: isize = 4096;
    const MAX_CERT_DER_BYTES: usize = 16 * 1024 * 1024;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFArrayGetCount(the_array: *const c_void) -> isize;
        fn CFArrayGetValueAtIndex(the_array: *const c_void, idx: isize) -> *const c_void;
        fn CFDataGetLength(the_data: *const c_void) -> isize;
        fn CFDataGetBytePtr(the_data: *const c_void) -> *const u8;
        fn CFRelease(cf: *const c_void);
    }
    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        fn SecTrustCopyAnchorCertificates(anchors: *mut *const c_void) -> i32;
        fn SecCertificateCopyData(certificate: *const c_void) -> *const c_void;
    }

    struct CfRef(*const c_void);
    impl Drop for CfRef {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned CoreFoundation object released once on drop.
                unsafe { CFRelease(self.0) };
            }
        }
    }

    let mut anchors_raw: *const c_void = std::ptr::null();
    // SAFETY: `anchors_raw` is a valid out-pointer; on status == 0 it follows the Create/Copy rule.
    let status = unsafe { SecTrustCopyAnchorCertificates(&raw mut anchors_raw) };
    if status != 0 || anchors_raw.is_null() {
        return Err(io::Error::other(format!(
            "SecTrustCopyAnchorCertificates failed with OSStatus={status}"
        )));
    }
    let _anchors_guard = CfRef(anchors_raw);

    // SAFETY: `anchors_raw` is a valid `CFArrayRef` owned by `_anchors_guard`.
    let count = unsafe { CFArrayGetCount(anchors_raw) }.clamp(0, MAX_ANCHORS);
    let mut out = Vec::new();
    for idx in 0..count {
        // SAFETY: `0 <= idx < CFArrayGetCount(anchors_raw)`.
        let cert_ref = unsafe { CFArrayGetValueAtIndex(anchors_raw, idx) };
        if cert_ref.is_null() {
            continue;
        }
        // SAFETY: `cert_ref` is a valid `SecCertificateRef`; returned `CFDataRef` is owned (Copy rule).
        let data_ref = unsafe { SecCertificateCopyData(cert_ref) };
        if data_ref.is_null() {
            continue;
        }
        let _data_guard = CfRef(data_ref);
        // SAFETY: `data_ref` is a valid `CFDataRef` owned by `_data_guard`.
        let len = unsafe { CFDataGetLength(data_ref) };
        // SAFETY: `data_ref` is a valid `CFDataRef` owned by `_data_guard`.
        let ptr = unsafe { CFDataGetBytePtr(data_ref) };
        if let Ok(byte_len) = usize::try_from(len)
            && byte_len > 0
            && byte_len <= MAX_CERT_DER_BYTES
            && !ptr.is_null()
        {
            // SAFETY: `ptr` is non-null and valid for `byte_len` bytes while `_data_guard` lives.
            let slice = unsafe { std::slice::from_raw_parts(ptr, byte_len) };
            out.push(slice.to_vec());
        }
    }
    Ok(out)
}
