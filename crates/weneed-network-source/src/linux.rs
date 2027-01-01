// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Linux UAPI socket, network namespace, interface, and TUN FFI wrappers.
//!
//! All raw `unsafe extern "C"` FFI calls and kernel ABI structs are confined
//! here so higher layers remain strictly `#![forbid(unsafe_code)]`.

use std::ffi::{CStr, CString, c_char, c_int, c_short, c_uint, c_ulong, c_ushort, c_void};
use std::fs::OpenOptions;
use std::io;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

const AF_INET: c_int = 2;
const AF_INET6: c_int = 10;
const SOCK_STREAM: c_int = 1;
const SOCK_DGRAM: c_int = 2;
const SOCK_RAW: c_int = 3;

const SOL_IP: c_int = 0;
const SOL_IPV6: c_int = 41;
const SOL_SOCKET: c_int = 1;
const SOL_TCP: c_int = 6;
const IPPROTO_RAW: c_int = 255;
const IPPROTO_MPTCP: c_int = 262;

const SO_REUSEADDR: c_int = 2;
const SO_SNDBUF: c_int = 7;
const SO_RCVBUF: c_int = 8;
const SO_KEEPALIVE: c_int = 9;
const SO_REUSEPORT: c_int = 15;
const SO_BINDTODEVICE: c_int = 25;
const SO_MARK: c_int = 36;

const IP_TOS: c_int = 1;
const IP_HDRINCL: c_int = 3;
const IP_MTU_DISCOVER: c_int = 10;
const IP_RECVTOS: c_int = 13;
const IP_PMTUDISC_WANT: c_int = 1;
const IP_PMTUDISC_DO: c_int = 2;
const IP_FREEBIND: c_int = 15;
const IP_TRANSPARENT: c_int = 19;
const IP_RECVORIGDSTADDR: c_int = 20;
const IP_ORIGDSTADDR: c_int = 20;
const IP_BIND_ADDRESS_NO_PORT: c_int = 24;
const SO_ORIGINAL_DST: c_int = 80;

const IPV6_MTU_DISCOVER: c_int = 23;
const IPV6_PMTUDISC_WANT: c_int = 1;
const IPV6_PMTUDISC_DO: c_int = 2;
const IPV6_V6ONLY: c_int = 26;
const IPV6_HDRINCL: c_int = 36;
const IPV6_RECVTCLASS: c_int = 66;
const IPV6_TCLASS: c_int = 67;
const IPV6_RECVORIGDSTADDR: c_int = 74;
const IPV6_ORIGDSTADDR: c_int = 74;
const IPV6_TRANSPARENT: c_int = 75;
const IPV6_FREEBIND: c_int = 78;
const IP6T_SO_ORIGINAL_DST: c_int = 80;

const TCP_NODELAY: c_int = 1;
const TCP_MAXSEG: c_int = 2;
const TCP_KEEPIDLE: c_int = 4;
const TCP_KEEPINTVL: c_int = 5;
const TCP_WINDOW_CLAMP: c_int = 10;
const TCP_CONGESTION: c_int = 13;
const TCP_USER_TIMEOUT: c_int = 18;
const TCP_REPAIR: c_int = 19;
const TCP_REPAIR_QUEUE: c_int = 20;
const TCP_QUEUE_SEQ: c_int = 21;
const TCP_RECV_QUEUE: c_int = 1;
const TCP_SEND_QUEUE: c_int = 2;
const TCP_FASTOPEN: c_int = 23;
const TCP_FASTOPEN_CONNECT: c_int = 30;
const TCP_BRUTAL_PARAMS: c_int = 23301;
#[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
const TIOCOUTQ: c_ulong = 0x4004_7473;
#[cfg(not(any(target_arch = "powerpc", target_arch = "powerpc64")))]
const TIOCOUTQ: c_ulong = 0x5411;

const F_GETFD: c_int = 1;
const F_SETFD: c_int = 2;
const F_GETFL: c_int = 3;
const F_SETFL: c_int = 4;
const F_DUPFD_CLOEXEC: c_int = 1030;
const FD_CLOEXEC: c_int = 1;

#[cfg(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "x86",
    target_arch = "arm",
    target_arch = "riscv64",
    target_arch = "loongarch64",
    target_arch = "powerpc64",
    target_arch = "s390x"
))]
const O_NONBLOCK: c_int = 0o4000;
const O_CLOEXEC: c_int = 0o2_000_000;
const SOCK_CLOEXEC: c_int = O_CLOEXEC;
const ECHILD: c_int = 10;

const AF_UNIX: c_int = 1;
#[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
const SO_PEERCRED: c_int = 21;
#[cfg(not(any(target_arch = "powerpc", target_arch = "powerpc64")))]
const SO_PEERCRED: c_int = 17;
const CLONE_NEWNET: c_int = 0x4000_0000;
const CLONE_NEWUSER: c_int = 0x1000_0000;
const CLOCK_REALTIME: c_int = 0;
const SIGKILL: c_int = 9;
const WNOHANG: c_int = 1;
const EINTR: c_int = 4;
#[cfg(any(target_arch = "mips", target_arch = "mips64"))]
const EINPROGRESS: c_int = 150;
#[cfg(not(any(target_arch = "mips", target_arch = "mips64")))]
const EINPROGRESS: c_int = 115;

const IFNAMSIZ: usize = 16;
const SIOCGIFFLAGS: c_ulong = 0x8913;
const SIOCSIFFLAGS: c_ulong = 0x8914;
#[cfg(not(target_os = "android"))]
const SIOCGIFMTU: c_ulong = 0x8921;
const SIOCSIFMTU: c_ulong = 0x8922;
const SIOCGIFINDEX: c_ulong = 0x8933;

// Linux `_IOC` direction encoding differs on PowerPC (`_IOC_DIRBITS = 3`, `_IOC_DIRSHIFT = 29`,
// `_IOC_READ = 2`, `_IOC_WRITE = 4`) compared to generic (`_IOC_DIRBITS = 2`, `_IOC_DIRSHIFT = 30`,
// `_IOC_WRITE = 1`, `_IOC_READ = 2`).
#[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
const TUNSETIFF: c_ulong = 0x8004_54ca;
#[cfg(not(any(target_arch = "powerpc", target_arch = "powerpc64")))]
const TUNSETIFF: c_ulong = 0x4004_54ca;
#[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
const TUNSETPERSIST: c_ulong = 0x8004_54cb;
#[cfg(not(any(target_arch = "powerpc", target_arch = "powerpc64")))]
const TUNSETPERSIST: c_ulong = 0x4004_54cb;
#[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
const TUNGETIFF: c_ulong = 0x4004_54d2;
#[cfg(not(any(target_arch = "powerpc", target_arch = "powerpc64")))]
const TUNGETIFF: c_ulong = 0x8004_54d2;

pub const IFF_UP: u32 = 0x1;
pub const IFF_LOOPBACK: u32 = 0x8;
pub const IFF_POINTOPOINT: u32 = 0x10;
pub const IFF_RUNNING: u32 = 0x40;
pub const IFF_TUN: c_short = 0x0001;
pub const IFF_MULTI_QUEUE: c_short = 0x0100;
pub const IFF_NO_PI: c_short = 0x1000;
// The kernel exposes this request bit in the signed, 16-bit ifreq flags.
const IFF_TUN_EXCL: c_short = 0x8000_u16.cast_signed();

#[repr(C)]
#[derive(Clone, Copy)]
struct InAddr {
    s_addr: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockaddrIn {
    family: c_ushort,
    port: c_ushort,
    addr: InAddr,
    zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct In6Addr {
    s6_addr: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockaddrIn6 {
    family: c_ushort,
    port: c_ushort,
    flowinfo: u32,
    addr: In6Addr,
    scope_id: u32,
}

#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct SockaddrStorage {
    data: [u8; 128],
}

impl Default for SockaddrStorage {
    fn default() -> Self {
        Self { data: [0; 128] }
    }
}

impl SockaddrStorage {
    fn family(&self) -> u16 {
        u16::from_ne_bytes([self.data[0], self.data[1]])
    }
}

#[repr(C)]
struct IoVec {
    iov_base: *mut c_void,
    iov_len: usize,
}

#[repr(C)]
struct MsgHdr {
    name: *mut c_void,
    namelen: u32,
    iov: *mut IoVec,
    iovlen: usize,
    control: *mut c_void,
    controllen: usize,
    flags: c_int,
}

#[repr(C)]
struct CmsgHdr {
    len: usize,
    level: c_int,
    ty: c_int,
}

#[repr(C)]
union IfrIfru {
    ifru_flags: c_short,
    ifru_ivalue: c_int,
    #[cfg(target_pointer_width = "64")]
    _pad: [u8; 24],
    #[cfg(target_pointer_width = "32")]
    _pad: [u8; 16],
}

#[repr(C)]
struct IfReq {
    ifr_name: [u8; IFNAMSIZ],
    ifr_ifru: IfrIfru,
}

#[cfg(not(target_os = "android"))]
#[repr(C)]
#[allow(
    clippy::struct_field_names,
    reason = "matches POSIX struct ifaddrs C ABI field names"
)]
struct IfAddrs {
    ifa_next: *mut IfAddrs,
    ifa_name: *mut c_char,
    ifa_flags: c_uint,
    ifa_addr: *const c_void,
    ifa_netmask: *const c_void,
    ifa_ifu: *mut c_void,
    ifa_data: *mut c_void,
}

unsafe extern "C" {
    fn geteuid() -> c_uint;
    fn getegid() -> c_uint;
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn bind(sockfd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
    fn connect(sockfd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
    fn listen(sockfd: c_int, backlog: c_int) -> c_int;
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
    fn recvmsg(sockfd: c_int, msg: *mut MsgHdr, flags: c_int) -> isize;
    fn sendmsg(sockfd: c_int, msg: *const MsgHdr, flags: c_int) -> isize;
    fn sendto(
        sockfd: c_int,
        buf: *const c_void,
        len: usize,
        flags: c_int,
        dest_addr: *const c_void,
        addrlen: u32,
    ) -> isize;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn setns(fd: c_int, nstype: c_int) -> c_int;
    fn unshare(flags: c_int) -> c_int;
    fn pipe2(fds: *mut c_int, flags: c_int) -> c_int;
    fn fork() -> c_int;
    fn close(fd: c_int) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn _exit(status: c_int) -> !;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn waitpid(pid: c_int, wstatus: *mut c_int, options: c_int) -> c_int;
    fn clock_settime(clk_id: c_int, tp: *const RawTimespec) -> c_int;
    #[cfg(target_pointer_width = "32")]
    fn syscall(num: std::ffi::c_long, ...) -> std::ffi::c_long;
    fn if_nametoindex(ifname: *const c_char) -> c_uint;
    fn if_indextoname(ifindex: c_uint, ifname: *mut c_char) -> *mut c_char;
    #[cfg(not(target_os = "android"))]
    fn getifaddrs(ifap: *mut *mut IfAddrs) -> c_int;
    #[cfg(not(target_os = "android"))]
    fn freeifaddrs(ifa: *mut IfAddrs);
}

#[cfg(all(target_pointer_width = "32", target_arch = "mips"))]
// Linux 5.1+ MIPS O32 Y2038-safe syscall number (4000 + 404).
const SYS_CLOCK_SETTIME64: std::ffi::c_long = 4404;
#[cfg(all(target_pointer_width = "32", not(target_arch = "mips")))]
// Linux 5.1+ unified 32-bit Y2038-safe syscall number (x86, arm, powerpc, riscv32, s390, sparc).
const SYS_CLOCK_SETTIME64: std::ffi::c_long = 404;

#[cfg(target_pointer_width = "32")]
#[repr(C)]
struct KernelTimespec64 {
    tv_sec: i64,
    tv_nsec: i64,
}

// On 32-bit musl 1.2+ (time64), `struct timespec` uses 64-bit `tv_sec` and an
// endian-padded 64-bit `tv_nsec` slot binary-identical to `{ i64, i64 }` for `0..1e9`.
#[cfg(any(target_pointer_width = "64", target_env = "musl"))]
type RawTimeT = i64;
#[cfg(all(target_pointer_width = "32", not(target_env = "musl")))]
type RawTimeT = std::ffi::c_long;

#[cfg(any(target_pointer_width = "64", target_env = "musl"))]
type RawTimespecNsec = i64;
#[cfg(all(target_pointer_width = "32", not(target_env = "musl")))]
type RawTimespecNsec = std::ffi::c_long;

#[repr(C)]
struct RawTimespec {
    tv_sec: RawTimeT,
    tv_nsec: RawTimespecNsec,
}

#[repr(C)]
struct SockaddrUn {
    sun_family: c_ushort,
    sun_path: [u8; 108],
}

#[repr(C)]
struct RawUCred {
    pid: i32,
    uid: u32,
    gid: u32,
}

#[allow(
    clippy::struct_excessive_bools,
    reason = "public Linux socket option configuration exposes independent POSIX/Linux socket flags"
)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LinuxSocketOptions<'a> {
    pub bind_interface: Option<&'a str>,
    pub routing_mark: u32,
    pub reuse_addr: bool,
    pub reuse_port: bool,
    pub transparent: bool,
    pub recv_origdst: bool,
    pub ipv6_only: Option<bool>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LinuxInterfaceAddress {
    pub addr: IpAddr,
    pub prefix_len: u8,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LinuxInterfaceInfo {
    pub index: u32,
    pub name: String,
    pub flags: u32,
    pub mtu: Option<u32>,
    pub addresses: Vec<LinuxInterfaceAddress>,
}

impl LinuxInterfaceInfo {
    #[must_use]
    pub const fn is_up(&self) -> bool {
        (self.flags & IFF_UP) != 0
    }

    #[must_use]
    pub const fn is_loopback(&self) -> bool {
        (self.flags & IFF_LOOPBACK) != 0
    }

    #[must_use]
    pub const fn is_running(&self) -> bool {
        (self.flags & IFF_RUNNING) != 0
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LinuxDefaultRouteInterface {
    pub interface: LinuxInterfaceInfo,
    pub metric: u32,
    pub gateway_ipv4: Option<Ipv4Addr>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LinuxDefaultIpv6RouteInterface {
    pub interface: LinuxInterfaceInfo,
    pub metric: u32,
    pub gateway_ipv6: Option<Ipv6Addr>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LinuxTunFdInfo {
    pub name: String,
    pub flags: i16,
}

#[must_use]
pub fn effective_uid() -> u32 {
    // SAFETY: `geteuid` is always safe and cannot fail.
    unsafe { geteuid() }
}

/// Resolves a Linux network interface name to its kernel index via `if_nametoindex`.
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
        let err = io::Error::last_os_error();
        return Err(if err.raw_os_error().is_some_and(|code| code != 0) {
            err
        } else {
            io::Error::new(io::ErrorKind::NotFound, format!("unknown interface: {name}"))
        });
    }
    Ok(index)
}

/// Resolves a non-zero Linux interface index to its name via `if_indextoname`.
///
/// # Errors
/// Returns an error if `index == 0`, the interface does not exist, or the name is invalid UTF-8.
pub fn if_index_to_name(index: u32) -> io::Result<String> {
    if index == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface index must be non-zero",
        ));
    }
    let mut buf = [0_u8; IFNAMSIZ];
    // SAFETY: `buf` provides `IFNAMSIZ` writable bytes as required by `if_indextoname`.
    let ptr = unsafe { if_indextoname(index, buf.as_mut_ptr().cast::<c_char>()) };
    if ptr.is_null() {
        return Err(io::Error::last_os_error());
    }
    let cstr = CStr::from_bytes_until_nul(&buf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "unterminated interface name"))?;
    cstr.to_str()
        .map(str::to_owned)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 interface name"))
}

/// Opens a Linux network namespace file at `path` read-only.
///
/// # Errors
/// Returns an OS I/O error if `path` cannot be opened.
pub fn open_netns_file(path: &str) -> io::Result<OwnedFd> {
    let file = OpenOptions::new().read(true).open(path)?;
    Ok(OwnedFd::from(file))
}

/// Runs `f` inside a dedicated short-lived OS thread attached to `netns` so worker
/// threads never retain a switched network namespace.
///
/// # Errors
/// Returns an error if cloning `netns`, spawning the helper thread, calling `setns`, or `f` fails.
pub fn run_in_netns_fd<T, F>(netns: BorrowedFd<'_>, f: F) -> io::Result<T>
where
    T: Send,
    F: FnOnce() -> io::Result<T> + Send,
{
    let owned_ns = netns.try_clone_to_owned()?;
    std::thread::scope(|scope| {
        let handle = std::thread::Builder::new()
            .name("weneed-netns".to_owned())
            .spawn_scoped(scope, move || -> io::Result<T> {
                // SAFETY: `owned_ns` is a valid owned network namespace descriptor on a dedicated thread.
                let rc = unsafe { setns(owned_ns.as_raw_fd(), CLONE_NEWNET) };
                if rc != 0 {
                    return Err(io::Error::last_os_error());
                }
                f()
            })
            .map_err(io::Error::other)?;
        match handle.join() {
            Ok(res) => res,
            Err(_) => Err(io::Error::other("netns helper thread panicked")),
        }
    })
}

/// Creates a fresh anonymous network namespace via `unshare(CLONE_NEWNET)` and
/// returns an `OwnedFd` referencing it (`thread-self/ns/net`). While the returned
/// `OwnedFd` (or any socket created inside it) remains alive, callers can target the
/// same namespace via [`run_in_netns_fd`].
///
/// # Errors
/// Returns an error if spawning the helper thread, `unshare`, loopback bring-up, or opening the ns fd fails.
pub fn create_unshared_netns(bring_up_loopback: bool) -> io::Result<OwnedFd> {
    let handle = std::thread::Builder::new()
        .name("weneed-unshare-netns".to_owned())
        .spawn(move || -> io::Result<OwnedFd> {
            // SAFETY: Executed on a dedicated short-lived helper thread; `CLONE_NEWNET` only affects this thread.
            if unsafe { unshare(CLONE_NEWNET) } != 0 {
                return Err(io::Error::last_os_error());
            }
            if bring_up_loopback {
                bring_up_loopback_in_current_netns()?;
            }
            let file = OpenOptions::new()
                .read(true)
                .open("/proc/thread-self/ns/net")?;
            Ok(OwnedFd::from(file))
        })
        .map_err(io::Error::other)?;
    match handle.join() {
        Ok(res) => res,
        Err(_) => Err(io::Error::other("unshare helper thread panicked")),
    }
}

/// Ensures the `"lo"` loopback interface is `IFF_UP` in the current network namespace.
///
/// # Errors
/// Returns an error if querying or setting interface flags via `ioctl` fails.
pub fn bring_up_loopback_in_current_netns() -> io::Result<()> {
    let flags = get_if_flags("lo")?;
    let iff_up = i16::try_from(IFF_UP).unwrap_or(1);
    if (flags & iff_up) == 0 {
        set_if_flags("lo", flags | iff_up)?;
    }
    Ok(())
}

/// Duplicates `raw_fd` with `F_DUPFD_CLOEXEC` starting at `min_fd`.
///
/// # Errors
/// Returns an OS I/O error if `fcntl(F_DUPFD_CLOEXEC)` fails.
pub fn dup_fd_cloexec(raw_fd: RawFd, min_fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: `fcntl(F_DUPFD_CLOEXEC)` either returns a newly allocated non-negative FD or `-1`.
    let duped = unsafe { fcntl(raw_fd, F_DUPFD_CLOEXEC, min_fd) };
    if duped < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `duped >= 0` is a freshly duplicated file descriptor uniquely owned here.
    Ok(unsafe { OwnedFd::from_raw_fd(duped) })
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

/// Applies [`LinuxSocketOptions`] (`SO_REUSEADDR`, `SO_REUSEPORT`, `IP_TRANSPARENT`,
/// `IP_RECVORIGDSTADDR`, `SO_MARK`, `SO_BINDTODEVICE`, `IPV6_V6ONLY`) to `fd`.
///
/// # Errors
/// Returns an OS I/O error if any required `setsockopt` call fails or `bind_interface` is invalid.
pub fn apply_socket_options_fd(
    fd: RawFd,
    options: &LinuxSocketOptions<'_>,
    is_ipv6: bool,
) -> io::Result<()> {
    if options.reuse_addr {
        set_sockopt_int(fd, SOL_SOCKET, SO_REUSEADDR, 1)?;
    }
    if options.reuse_port {
        set_sockopt_int(fd, SOL_SOCKET, SO_REUSEPORT, 1)?;
    }
    if is_ipv6 && let Some(v6only) = options.ipv6_only {
        set_sockopt_int(fd, SOL_IPV6, IPV6_V6ONLY, c_int::from(v6only))?;
    }
    if options.transparent {
        if is_ipv6 {
            set_sockopt_int(fd, SOL_IPV6, IPV6_TRANSPARENT, 1)?;
            if options.ipv6_only != Some(true) {
                let _ = set_sockopt_int(fd, SOL_IP, IP_TRANSPARENT, 1);
            }
        } else {
            set_sockopt_int(fd, SOL_IP, IP_TRANSPARENT, 1)?;
        }
    }
    if options.recv_origdst {
        if is_ipv6 {
            set_sockopt_int(fd, SOL_IPV6, IPV6_RECVORIGDSTADDR, 1)?;
            let _ = set_sockopt_int(fd, SOL_IPV6, IPV6_RECVTCLASS, 1);
            if options.ipv6_only != Some(true) {
                let _ = set_sockopt_int(fd, SOL_IP, IP_RECVORIGDSTADDR, 1);
                let _ = set_sockopt_int(fd, SOL_IP, IP_RECVTOS, 1);
            }
        } else {
            set_sockopt_int(fd, SOL_IP, IP_RECVORIGDSTADDR, 1)?;
            let _ = set_sockopt_int(fd, SOL_IP, IP_RECVTOS, 1);
        }
    }
    apply_mark_and_bind_iface_fd(fd, options.routing_mark, options.bind_interface)
}

fn apply_mark_and_bind_iface_fd(
    fd: RawFd,
    routing_mark: u32,
    bind_interface: Option<&str>,
) -> io::Result<()> {
    if routing_mark != 0 {
        let mark = c_int::try_from(routing_mark).unwrap_or_else(|_| {
            // Preserve exact unsigned 32-bit bit pattern when fwmark exceeds i32::MAX.
            i32::from_ne_bytes(routing_mark.to_ne_bytes())
        });
        set_sockopt_int(fd, SOL_SOCKET, SO_MARK, mark)?;
    }
    if let Some(iface) = bind_interface {
        if iface.is_empty() || iface.len() >= IFNAMSIZ {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "bindInterface must be 1..=15 bytes",
            ));
        }
        let cname = CString::new(iface).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "bindInterface contains NUL byte",
            )
        })?;
        let bytes = cname.as_bytes_with_nul();
        let len = u32::try_from(bytes.len()).map_err(|_| io::Error::from_raw_os_error(22))?;
        // SAFETY: `bytes` is a NUL-terminated buffer of length `len` (`<= IFNAMSIZ`).
        let rc = unsafe {
            setsockopt(
                fd,
                SOL_SOCKET,
                SO_BINDTODEVICE,
                bytes.as_ptr().cast::<c_void>(),
                len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Queries the pre-NAT destination address on a redirected TCP stream (`SO_ORIGINAL_DST`).
///
/// # Errors
/// Returns an error if `local_addr()` or `getsockopt` fails.
pub fn get_original_dst_tcp(stream: &std::net::TcpStream) -> io::Result<SocketAddr> {
    let local = stream.local_addr()?;
    get_original_dst_fd(stream.as_fd(), local)
}

/// Queries the pre-NAT destination address on `fd` via `SO_ORIGINAL_DST` / `IP6T_SO_ORIGINAL_DST`.
///
/// # Errors
/// Returns an error if `getsockopt` fails or returns an invalid sockaddr.
pub fn get_original_dst_fd(fd: BorrowedFd<'_>, local: SocketAddr) -> io::Result<SocketAddr> {
    let fd = fd.as_raw_fd();
    if local.is_ipv6() {
        let prefer_v4 = matches!(local.ip(), IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some());
        if prefer_v4 && let Ok(addr) = getsockopt_original_dst_v4(fd) {
            return Ok(addr);
        }
        match getsockopt_original_dst_v6(fd) {
            Ok(addr) => Ok(unmap_ipv4_mapped(addr)),
            Err(err) if !prefer_v4 => getsockopt_original_dst_v4(fd).or(Err(err)),
            Err(err) => Err(err),
        }
    } else {
        getsockopt_original_dst_v4(fd)
    }
}

/// Binds a nonblocking `CLOEXEC` Linux TCP listener with [`LinuxSocketOptions`].
///
/// # Errors
/// Returns an OS I/O error if `socket`, `setsockopt`, `bind`, `listen`, or nonblocking setup fails.
pub fn bind_linux_tcp_listener(
    addr: SocketAddr,
    options: &LinuxSocketOptions<'_>,
    backlog: i32,
) -> io::Result<std::net::TcpListener> {
    let domain = if addr.is_ipv6() { AF_INET6 } else { AF_INET };
    // SAFETY: `socket` creates a fresh kernel descriptor with `SOCK_CLOEXEC` atomically.
    let fd_num = unsafe { socket(domain, SOCK_STREAM | SOCK_CLOEXEC, 0) };
    if fd_num < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd_num >= 0` is a newly created descriptor uniquely owned here.
    let fd = unsafe { OwnedFd::from_raw_fd(fd_num) };
    set_fd_cloexec(fd.as_raw_fd())?;
    apply_socket_options_fd(fd.as_raw_fd(), options, addr.is_ipv6())?;
    bind_raw_addr(fd.as_raw_fd(), addr)?;
    // SAFETY: `fd` is a bound TCP socket owned by `fd`.
    if unsafe { listen(fd.as_raw_fd(), backlog.max(16)) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let listener = std::net::TcpListener::from(fd);
    listener.set_nonblocking(true)?;
    Ok(listener)
}

/// Binds a nonblocking `CLOEXEC` Linux UDP listener with [`LinuxSocketOptions`].
///
/// # Errors
/// Returns an OS I/O error if `socket`, `setsockopt`, `bind`, or nonblocking setup fails.
pub fn bind_linux_udp_listener(
    addr: SocketAddr,
    options: &LinuxSocketOptions<'_>,
) -> io::Result<std::net::UdpSocket> {
    let domain = if addr.is_ipv6() { AF_INET6 } else { AF_INET };
    // SAFETY: `socket` creates a fresh kernel descriptor with `SOCK_CLOEXEC` atomically.
    let fd_num = unsafe { socket(domain, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
    if fd_num < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd_num >= 0` is a newly created descriptor uniquely owned here.
    let fd = unsafe { OwnedFd::from_raw_fd(fd_num) };
    set_fd_cloexec(fd.as_raw_fd())?;
    apply_socket_options_fd(fd.as_raw_fd(), options, addr.is_ipv6())?;
    bind_raw_addr(fd.as_raw_fd(), addr)?;
    let udp = std::net::UdpSocket::from(fd);
    udp.set_nonblocking(true)?;
    Ok(udp)
}

#[repr(C, align(8))]
struct TproxyControlBuf([u8; 256]);

/// Receives a UDP datagram along with its peer address and optional `IP_ORIGDSTADDR` cmsg.
///
/// # Errors
/// Returns an error if `recvmsg` fails or returns an invalid peer sockaddr.
pub fn recv_tproxy_udp_origdst(
    socket: &std::net::UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, Option<SocketAddr>)> {
    let (len, peer, orig_dst, _dscp) = recv_tproxy_udp_origdst_with_dscp(socket, buf)?;
    Ok((len, peer, orig_dst))
}

/// Receives a UDP datagram along with its peer address, optional `IP_ORIGDSTADDR` /
/// `IPV6_ORIGDSTADDR` cmsg, and optional DSCP (`0..=63`) extracted from `IP_TOS` / `IPV6_TCLASS`.
///
/// # Errors
/// Returns an error if `recvmsg` fails or returns an invalid peer sockaddr.
pub fn recv_tproxy_udp_origdst_with_dscp(
    socket: &std::net::UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, Option<SocketAddr>, Option<u8>)> {
    recv_tproxy_udp_origdst_with_dscp_fd(socket.as_fd(), buf)
}

/// Receives a UDP datagram from a borrowed file descriptor along with its peer address,
/// optional `IP_ORIGDSTADDR` / `IPV6_ORIGDSTADDR` cmsg, and optional DSCP (`0..=63`).
///
/// # Errors
/// Returns an error if `recvmsg` fails or returns an invalid peer sockaddr.
pub fn recv_tproxy_udp_origdst_with_dscp_fd(
    fd: BorrowedFd<'_>,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, Option<SocketAddr>, Option<u8>)> {
    let mut name = SockaddrStorage::default();
    let mut iov = IoVec {
        iov_base: buf.as_mut_ptr().cast::<c_void>(),
        iov_len: buf.len(),
    };
    let mut control = TproxyControlBuf([0_u8; 256]);
    let mut msg = MsgHdr {
        name: (&raw mut name).cast::<c_void>(),
        namelen: u32::try_from(size_of::<SockaddrStorage>()).unwrap_or(128),
        iov: &raw mut iov,
        iovlen: 1,
        control: control.0.as_mut_ptr().cast::<c_void>(),
        controllen: control.0.len(),
        flags: 0,
    };
    let n = loop {
        // SAFETY: `fd` is a valid live socket descriptor and `msg` references live stack/caller buffers (`name`, `iov`, `control`).
        let rc = unsafe { recvmsg(fd.as_raw_fd(), &raw mut msg, 0) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(EINTR) {
                continue;
            }
            return Err(err);
        }
        break rc;
    };
    let peer = sockaddr_storage_to_socket_addr(&name, msg.namelen)?;
    let peer = unmap_ipv4_mapped(peer);
    let control_len = msg.controllen.min(control.0.len());
    let (orig_dst, dscp) = parse_tproxy_cmsg_bytes(&control.0[..control_len]);
    Ok((n.cast_unsigned(), peer, orig_dst.map(unmap_ipv4_mapped), dscp))
}

/// Binds a transparent UDP reply socket matching `orig_dst`.
///
/// # Errors
/// Returns an OS I/O error if socket creation, option setup, or binding fails.
pub fn bind_tproxy_udp_reply_socket(
    orig_dst: SocketAddr,
    bind_interface: Option<&str>,
    routing_mark: u32,
) -> io::Result<std::net::UdpSocket> {
    let options = LinuxSocketOptions {
        bind_interface,
        routing_mark,
        reuse_addr: true,
        reuse_port: true,
        transparent: true,
        recv_origdst: false,
        ipv6_only: orig_dst.is_ipv6().then_some(false),
    };
    bind_linux_udp_listener(orig_dst, &options)
}

/// Creates a new single-queue interface. The kernel chooses the final name for
/// an unnamed device or a template. An existing device is never attached.
///
/// # Errors
/// Returns `AlreadyExists` for a name collision or the original setup error.
pub fn create_tun_device(requested_name: Option<&str>) -> io::Result<(OwnedFd, String)> {
    configure_tun(requested_name, IFF_TUN | IFF_NO_PI | IFF_TUN_EXCL)
}

/// Opens a nonblocking TUN queue, possibly attaching to an existing interface.
/// This operation does not establish ownership. Self-managed devices must use
/// [`create_tun_device`].
///
/// # Errors
/// Returns an error if opening `/dev/net/tun`, `TUNSETIFF`, nonblocking setup, or reading the assigned name fails.
pub fn open_tun_device(
    requested_name: Option<&str>,
    multi_queue: bool,
) -> io::Result<(OwnedFd, String)> {
    let extra = if multi_queue { IFF_MULTI_QUEUE } else { 0 };
    configure_tun(requested_name, IFF_TUN | IFF_NO_PI | extra)
}

fn configure_tun(requested_name: Option<&str>, flags: c_short) -> io::Result<(OwnedFd, String)> {
    let file = OpenOptions::new().read(true).write(true).open("/dev/net/tun")?;
    let fd = OwnedFd::from(file);
    let mut ifr = make_ifreq(requested_name.unwrap_or(""))?;
    ifr.ifr_ifru.ifru_flags = flags;
    // SAFETY: `fd` is an open `/dev/net/tun` descriptor and `ifr` is an initialized `IfReq`.
    if unsafe { ioctl(fd.as_raw_fd(), TUNSETIFF, &raw mut ifr) } < 0 {
        let error = io::Error::last_os_error();
        if flags & IFF_TUN_EXCL != 0 && error.kind() == io::ErrorKind::ResourceBusy {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, error));
        }
        return Err(error);
    }
    set_fd_nonblocking(fd.as_raw_fd(), true)?;
    let assigned_name = parse_ifreq_name(&ifr)?;
    Ok((fd, assigned_name))
}

/// Queries the assigned name and flags of an open TUN file descriptor via `TUNGETIFF`.
///
/// # Errors
/// Returns an error if `ioctl(TUNGETIFF)` fails or the returned name is invalid.
pub fn inspect_tun_fd(fd: BorrowedFd<'_>) -> io::Result<LinuxTunFdInfo> {
    let mut ifr = IfReq {
        ifr_name: [0_u8; IFNAMSIZ],
        ifr_ifru: IfrIfru { ifru_flags: 0 },
    };
    // SAFETY: `fd` is a borrowed live descriptor and `ifr` is a writable `IfReq`.
    if unsafe { ioctl(fd.as_raw_fd(), TUNGETIFF, &raw mut ifr) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let name = parse_ifreq_name(&ifr)?;
    // SAFETY: `TUNGETIFF` populates `ifr_ifru.ifru_flags`.
    let flags = unsafe { ifr.ifr_ifru.ifru_flags };
    Ok(LinuxTunFdInfo { name, flags })
}

/// Sets or clears persistence (`TUNSETPERSIST`) on a TUN file descriptor.
///
/// # Errors
/// Returns an OS I/O error if `ioctl(TUNSETPERSIST)` fails.
pub fn set_tun_persist(fd: BorrowedFd<'_>, persist: bool) -> io::Result<()> {
    let val: c_int = i32::from(persist);
    // SAFETY: `fd` is a borrowed live TUN descriptor and `TUNSETPERSIST` takes an integer flag.
    if unsafe { ioctl(fd.as_raw_fd(), TUNSETPERSIST, val) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Reads interface flags via `SIOCGIFFLAGS`.
///
/// # Errors
/// Returns an error if `ifname` is invalid or `ioctl(SIOCGIFFLAGS)` fails.
pub fn get_if_flags(ifname: &str) -> io::Result<i16> {
    let sock = dummy_ioctl_socket()?;
    let mut ifr = make_ifreq(ifname)?;
    // SAFETY: `sock` is a live `AF_INET` socket and `ifr` is an initialized `IfReq`.
    if unsafe { ioctl(sock.as_raw_fd(), SIOCGIFFLAGS, &raw mut ifr) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `SIOCGIFFLAGS` populates `ifr_ifru.ifru_flags`.
    Ok(unsafe { ifr.ifr_ifru.ifru_flags })
}

/// Updates interface flags via `SIOCSIFFLAGS`.
///
/// # Errors
/// Returns an error if `ifname` is invalid or `ioctl(SIOCSIFFLAGS)` fails.
pub fn set_if_flags(ifname: &str, flags: i16) -> io::Result<()> {
    let sock = dummy_ioctl_socket()?;
    let mut ifr = make_ifreq(ifname)?;
    ifr.ifr_ifru.ifru_flags = flags;
    // SAFETY: `sock` is a live `AF_INET` socket and `ifr` is initialized with `ifru_flags`.
    if unsafe { ioctl(sock.as_raw_fd(), SIOCSIFFLAGS, &raw mut ifr) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Updates interface MTU via `SIOCSIFMTU`.
///
/// # Errors
/// Returns an error if `ifname` is invalid, `mtu` overflows `c_int`, or `ioctl(SIOCSIFMTU)` fails.
pub fn set_if_mtu(ifname: &str, mtu: u32) -> io::Result<()> {
    let sock = dummy_ioctl_socket()?;
    let mut ifr = make_ifreq(ifname)?;
    let mtu_i32 = c_int::try_from(mtu)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "mtu overflows i32"))?;
    ifr.ifr_ifru.ifru_ivalue = mtu_i32;
    // SAFETY: `sock` is a live `AF_INET` socket and `ifr` is initialized with `ifru_ivalue`.
    if unsafe { ioctl(sock.as_raw_fd(), SIOCSIFMTU, &raw mut ifr) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Queries an interface index via `SIOCGIFINDEX`.
///
/// # Errors
/// Returns an error if `ifname` is invalid, `ioctl(SIOCGIFINDEX)` fails, or the index is negative.
pub fn get_if_index_via_ioctl(ifname: &str) -> io::Result<u32> {
    let sock = dummy_ioctl_socket()?;
    let mut ifr = make_ifreq(ifname)?;
    // SAFETY: `sock` is a live `AF_INET` socket and `ifr` is an initialized `IfReq`.
    if unsafe { ioctl(sock.as_raw_fd(), SIOCGIFINDEX, &raw mut ifr) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `SIOCGIFINDEX` populates `ifr_ifru.ifru_ivalue`.
    let idx = unsafe { ifr.ifr_ifru.ifru_ivalue };
    u32::try_from(idx).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "negative ifindex"))
}

#[cfg(target_os = "linux")]
#[path = "linux_addresses.rs"]
mod addresses;

/// Reads a single Linux interface by kernel index, independently of address labels.
///
/// # Errors
/// Returns an error if the interface disappears or its address dump fails.
#[cfg(target_os = "linux")]
pub fn query_linux_interface(name: &str) -> io::Result<LinuxInterfaceInfo> {
    let lookup = || {
        if_name_to_index(name).map_err(|e| match e.raw_os_error() {
            Some(libc::ENODEV | libc::ENXIO) => io::Error::new(io::ErrorKind::NotFound, e),
            _ => e,
        })
    };
    let index = lookup()?;
    let flags = u32::from(get_if_flags(name)?.cast_unsigned());
    let mtu = get_if_mtu_with_sock(dummy_ioctl_socket()?.as_raw_fd(), name).ok();
    let addresses = addresses::for_link(index)?;
    if lookup()? != index {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "network interface replaced",
        ));
    }
    Ok(LinuxInterfaceInfo {
        index,
        name: name.to_owned(),
        flags,
        mtu,
        addresses,
    })
}

/// Enumerates Linux network interfaces and their addresses via `getifaddrs` (returns empty on Android).
///
/// # Errors
/// Returns an error if `getifaddrs` or helper socket creation fails.
pub fn query_linux_interfaces() -> io::Result<Vec<LinuxInterfaceInfo>> {
    #[cfg(target_os = "android")]
    {
        Ok(Vec::new())
    }
    #[cfg(not(target_os = "android"))]
    query_linux_interfaces_getifaddrs()
}

#[cfg(not(target_os = "android"))]
fn query_linux_interfaces_getifaddrs() -> io::Result<Vec<LinuxInterfaceInfo>> {
    struct FreeGuard(*mut IfAddrs);
    impl Drop for FreeGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `getifaddrs` and is freed exactly once.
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
    let sock = dummy_ioctl_socket()?;
    let mut by_name: std::collections::BTreeMap<String, LinuxInterfaceInfo> =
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
        cursor = item.ifa_next;
        if item.ifa_name.is_null() {
            continue;
        }
        // SAFETY: `ifa_name` is a non-null NUL-terminated C string owned by `getifaddrs`.
        let Ok(name) = (unsafe { CStr::from_ptr(item.ifa_name) }).to_str() else {
            continue;
        };
        let entry = by_name.entry(name.to_owned()).or_insert_with(|| {
            let index = if_name_to_index(name).unwrap_or(0);
            let mtu = get_if_mtu_with_sock(sock.as_raw_fd(), name).ok();
            LinuxInterfaceInfo {
                index,
                name: name.to_owned(),
                flags: item.ifa_flags,
                mtu,
                addresses: Vec::new(),
            }
        });
        entry.flags |= item.ifa_flags;
        if !item.ifa_addr.is_null() {
            // SAFETY: `ifa_addr` points to a libc `sockaddr` beginning with `sa_family: c_ushort`.
            let family = unsafe { std::ptr::read_unaligned(item.ifa_addr.cast::<c_ushort>()) };
            let addr = if i32::from(family) == AF_INET {
                // SAFETY: `sa_family == AF_INET` implies `ifa_addr` points to a valid `SockaddrIn`.
                let raw = unsafe { std::ptr::read_unaligned(item.ifa_addr.cast::<SockaddrIn>()) };
                Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(raw.addr.s_addr))))
            } else if i32::from(family) == AF_INET6 {
                // SAFETY: `sa_family == AF_INET6` implies `ifa_addr` points to a valid `SockaddrIn6`.
                let raw = unsafe { std::ptr::read_unaligned(item.ifa_addr.cast::<SockaddrIn6>()) };
                Some(IpAddr::V6(Ipv6Addr::from(raw.addr.s6_addr)))
            } else {
                None
            };
            if let Some(ip) = addr {
                let prefix_len = if !item.ifa_netmask.is_null() {
                    // SAFETY: `ifa_netmask` is a non-null `sockaddr` returned by Linux `getifaddrs`.
                    unsafe { netmask_prefix_len(item.ifa_netmask, ip) }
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
                    entry.addresses.push(LinuxInterfaceAddress {
                        addr: ip,
                        prefix_len,
                    });
                }
            }
        }
    }
    let mut out: Vec<LinuxInterfaceInfo> = by_name.into_values().collect();
    out.sort_by(|a, b| a.index.cmp(&b.index).then_with(|| a.name.cmp(&b.name)));
    Ok(out)
}

/// Detects the lowest-metric IPv4 default route interface from `/proc/net/route`.
///
/// # Errors
/// Returns an error if `/proc/net/route` cannot be read or interface enumeration fails.
pub fn detect_default_ipv4_interface() -> io::Result<Option<LinuxDefaultRouteInterface>> {
    const RTF_UP: u32 = 0x1;
    let content = match std::fs::read_to_string("/proc/thread-self/net/route") {
        Ok(text) => text,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            std::fs::read_to_string("/proc/net/route")?
        }
        Err(err) => return Err(err),
    };
    let mut candidates: Vec<(u32, String, Option<Ipv4Addr>)> = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        let iface = cols[0];
        let dest = cols[1];
        let gw_hex = cols[2];
        let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
        let metric = cols[6].parse::<u32>().unwrap_or(u32::MAX);
        let mask = cols[7];
        if (flags & RTF_UP) != 0 && dest == "00000000" && mask == "00000000" {
            let gateway_ipv4 = u32::from_str_radix(gw_hex, 16)
                .ok()
                .map(|raw| Ipv4Addr::from(raw.to_ne_bytes()))
                .filter(|ip| !ip.is_unspecified());
            candidates.push((metric, iface.to_owned(), gateway_ipv4));
        }
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let Some((metric, name, gateway_ipv4)) = candidates.into_iter().next() else {
        return Ok(None);
    };
    let interfaces = query_linux_interfaces()?;
    let Some(interface) = interfaces.into_iter().find(|info| info.name == name) else {
        return Ok(None);
    };
    Ok(Some(LinuxDefaultRouteInterface {
        interface,
        metric,
        gateway_ipv4,
    }))
}

#[must_use]
pub fn parse_proc_net_ipv6_route_default(
    content: &str,
) -> Option<(u32, String, Option<Ipv6Addr>)> {
    const RTF_UP: u32 = 0x1;
    const RTF_REJECT: u32 = 0x200;
    let mut candidates: Vec<(u32, String, Option<Ipv6Addr>)> = Vec::new();
    for line in content.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let dest = cols[0];
        let plen = cols[1];
        let next_hop = cols[4];
        let metric = u32::from_str_radix(cols[5], 16).unwrap_or(u32::MAX);
        let flags = u32::from_str_radix(cols[8], 16).unwrap_or(0);
        let iface = cols[9];
        if dest == "00000000000000000000000000000000"
            && plen == "00"
            // This probe has no source address; only consider source-independent routes.
            && cols[3] == "00"
            && (flags & RTF_UP) != 0
            && (flags & RTF_REJECT) == 0
            && iface != "lo"
        {
            let gateway_ipv6 = u128::from_str_radix(next_hop, 16)
                .ok()
                .map(Ipv6Addr::from)
                .filter(|ip| !ip.is_unspecified());
            candidates.push((metric, iface.to_owned(), gateway_ipv6));
        }
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    candidates.into_iter().next()
}

/// Detects the lowest-metric IPv6 default route interface from `/proc/net/ipv6_route`.
///
/// # Errors
/// Returns an error if `/proc/net/ipv6_route` cannot be read or interface enumeration fails.
pub fn detect_default_ipv6_interface() -> io::Result<Option<LinuxDefaultIpv6RouteInterface>> {
    let content = match std::fs::read_to_string("/proc/thread-self/net/ipv6_route") {
        Ok(text) => text,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            std::fs::read_to_string("/proc/net/ipv6_route")?
        }
        Err(err) => return Err(err),
    };
    let Some((metric, name, gateway_ipv6)) = parse_proc_net_ipv6_route_default(&content) else {
        return Ok(None);
    };
    let interfaces = query_linux_interfaces()?;
    let Some(interface) = interfaces.into_iter().find(|info| info.name == name) else {
        return Ok(None);
    };
    Ok(Some(LinuxDefaultIpv6RouteInterface {
        interface,
        metric,
        gateway_ipv6,
    }))
}

fn set_sockopt_int(fd: RawFd, level: c_int, optname: c_int, value: c_int) -> io::Result<()> {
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

fn getsockopt_original_dst_v4(fd: RawFd) -> io::Result<SocketAddr> {
    let mut addr = SockaddrIn {
        family: 0,
        port: 0,
        addr: InAddr { s_addr: 0 },
        zero: [0; 8],
    };
    let mut len = u32::try_from(size_of::<SockaddrIn>()).unwrap_or(16);
    // SAFETY: `addr` is writable for `len` bytes (`size_of::<SockaddrIn>()`) and `len` is in/out.
    let rc = unsafe {
        getsockopt(
            fd,
            SOL_IP,
            SO_ORIGINAL_DST,
            (&raw mut addr).cast::<c_void>(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if !usize::try_from(len).is_ok_and(|n| n >= size_of::<SockaddrIn>()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SO_ORIGINAL_DST returned truncated sockaddr_in",
        ));
    }
    if i32::from(addr.family) != AF_INET {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SO_ORIGINAL_DST returned non-IPv4 family",
        ));
    }
    let ip = Ipv4Addr::from(u32::from_be(addr.addr.s_addr));
    let port = u16::from_be(addr.port);
    Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
}

fn getsockopt_original_dst_v6(fd: RawFd) -> io::Result<SocketAddr> {
    let mut addr = SockaddrIn6 {
        family: 0,
        port: 0,
        flowinfo: 0,
        addr: In6Addr { s6_addr: [0; 16] },
        scope_id: 0,
    };
    let mut len = u32::try_from(size_of::<SockaddrIn6>()).unwrap_or(28);
    // SAFETY: `addr` is writable for `len` bytes (`size_of::<SockaddrIn6>()`) and `len` is in/out.
    let rc = unsafe {
        getsockopt(
            fd,
            SOL_IPV6,
            IP6T_SO_ORIGINAL_DST,
            (&raw mut addr).cast::<c_void>(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if !usize::try_from(len).is_ok_and(|n| n >= size_of::<SockaddrIn6>()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "IP6T_SO_ORIGINAL_DST returned truncated sockaddr_in6",
        ));
    }
    if i32::from(addr.family) != AF_INET6 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "IP6T_SO_ORIGINAL_DST returned non-IPv6 family",
        ));
    }
    let ip = Ipv6Addr::from(addr.addr.s6_addr);
    let port = u16::from_be(addr.port);
    Ok(SocketAddr::V6(SocketAddrV6::new(
        ip,
        port,
        addr.flowinfo,
        addr.scope_id,
    )))
}

fn bind_raw_addr(fd: RawFd, addr: SocketAddr) -> io::Result<()> {
    match addr {
        SocketAddr::V4(v4) => {
            let raw = SockaddrIn {
                family: u16::try_from(AF_INET).unwrap_or(2),
                port: v4.port().to_be(),
                addr: InAddr {
                    s_addr: u32::from(*v4.ip()).to_be(),
                },
                zero: [0; 8],
            };
            let len = u32::try_from(size_of::<SockaddrIn>()).unwrap_or(16);
            // SAFETY: `raw` is a fully initialized `SockaddrIn` valid for `len` bytes.
            if unsafe { bind(fd, (&raw const raw).cast::<c_void>(), len) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        SocketAddr::V6(v6) => {
            let raw = SockaddrIn6 {
                family: u16::try_from(AF_INET6).unwrap_or(10),
                port: v6.port().to_be(),
                flowinfo: v6.flowinfo(),
                addr: In6Addr {
                    s6_addr: v6.ip().octets(),
                },
                scope_id: v6.scope_id(),
            };
            let len = u32::try_from(size_of::<SockaddrIn6>()).unwrap_or(28);
            // SAFETY: `raw` is a fully initialized `SockaddrIn6` valid for `len` bytes.
            if unsafe { bind(fd, (&raw const raw).cast::<c_void>(), len) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

fn sockaddr_storage_to_socket_addr(storage: &SockaddrStorage, len: u32) -> io::Result<SocketAddr> {
    const {
        assert!(size_of::<SockaddrIn>() <= size_of::<SockaddrStorage>());
        assert!(size_of::<SockaddrIn6>() <= size_of::<SockaddrStorage>());
    }
    let len_usize = usize::try_from(len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "sockaddr length overflow"))?;
    if len_usize < size_of::<c_ushort>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short sockaddr_storage",
        ));
    }
    let family = i32::from(storage.family());
    if family == AF_INET {
        if len_usize < size_of::<SockaddrIn>() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "short sockaddr_in",
            ));
        }
        // SAFETY: `storage` is 128 initialized bytes (`>= size_of::<SockaddrIn>()`) and `SockaddrIn` is POD.
        let raw = unsafe { std::ptr::read_unaligned(std::ptr::from_ref(storage).cast::<SockaddrIn>()) };
        return Ok(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::from(u32::from_be(raw.addr.s_addr)),
            u16::from_be(raw.port),
        )));
    }
    if family == AF_INET6 {
        if len_usize < size_of::<SockaddrIn6>() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "short sockaddr_in6",
            ));
        }
        // SAFETY: `storage` is 128 initialized bytes (`>= size_of::<SockaddrIn6>()`) and `SockaddrIn6` is POD.
        let raw =
            unsafe { std::ptr::read_unaligned(std::ptr::from_ref(storage).cast::<SockaddrIn6>()) };
        return Ok(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::from(raw.addr.s6_addr),
            u16::from_be(raw.port),
            raw.flowinfo,
            raw.scope_id,
        )));
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("unsupported socket family: {family}"),
    ))
}

const fn cmsg_align(len: usize) -> usize {
    let align = size_of::<usize>();
    (len + align - 1) & !(align - 1)
}

fn parse_tproxy_cmsg_bytes(control: &[u8]) -> (Option<SocketAddr>, Option<u8>) {
    let hdr_size = size_of::<CmsgHdr>();
    let hdr_aligned = cmsg_align(hdr_size);
    let total = control.len();
    let base = control.as_ptr();
    let mut offset = 0_usize;
    let mut orig_dst: Option<SocketAddr> = None;
    let mut dscp: Option<u8> = None;
    while offset.checked_add(hdr_size).is_some_and(|end| end <= total) {
        // SAFETY: `offset + hdr_size <= total == control.len()`, so `hdr_size` bytes are readable.
        let hdr = unsafe { std::ptr::read_unaligned(base.add(offset).cast::<CmsgHdr>()) };
        if hdr.len < hdr_size || offset.checked_add(hdr.len).is_none_or(|end| end > total) {
            break;
        }
        if hdr.len >= hdr_aligned {
            let payload_len = hdr.len - hdr_aligned;
            let payload_offset = offset + hdr_aligned;
            if orig_dst.is_none()
                && hdr.level == SOL_IP
                && hdr.ty == IP_ORIGDSTADDR
                && payload_len >= size_of::<SockaddrIn>()
            {
                // SAFETY: `payload_offset + size_of::<SockaddrIn>() <= offset + hdr.len <= total == control.len()`.
                let raw = unsafe {
                    std::ptr::read_unaligned(base.add(payload_offset).cast::<SockaddrIn>())
                };
                if i32::from(raw.family) == AF_INET {
                    orig_dst = Some(SocketAddr::V4(SocketAddrV4::new(
                        Ipv4Addr::from(u32::from_be(raw.addr.s_addr)),
                        u16::from_be(raw.port),
                    )));
                }
            } else if orig_dst.is_none()
                && hdr.level == SOL_IPV6
                && hdr.ty == IPV6_ORIGDSTADDR
                && payload_len >= size_of::<SockaddrIn6>()
            {
                // SAFETY: `payload_offset + size_of::<SockaddrIn6>() <= offset + hdr.len <= total == control.len()`.
                let raw = unsafe {
                    std::ptr::read_unaligned(base.add(payload_offset).cast::<SockaddrIn6>())
                };
                if i32::from(raw.family) == AF_INET6 {
                    orig_dst = Some(SocketAddr::V6(SocketAddrV6::new(
                        Ipv6Addr::from(raw.addr.s6_addr),
                        u16::from_be(raw.port),
                        raw.flowinfo,
                        raw.scope_id,
                    )));
                }
            } else if dscp.is_none()
                && ((hdr.level == SOL_IP && (hdr.ty == IP_TOS || hdr.ty == IP_RECVTOS))
                    || (hdr.level == SOL_IPV6 && hdr.ty == IPV6_TCLASS))
            {
                if payload_len >= size_of::<c_int>() {
                    // SAFETY: `payload_offset + size_of::<c_int>() <= offset + hdr.len <= total == control.len()`.
                    let raw = unsafe {
                        std::ptr::read_unaligned(base.add(payload_offset).cast::<c_int>())
                    };
                    if let Ok(tos_or_tclass) = u8::try_from(raw) {
                        dscp = Some(tos_or_tclass >> 2);
                    }
                } else if payload_len >= 1 {
                    // SAFETY: `payload_offset + 1 <= offset + hdr.len <= total == control.len()`.
                    let tos_or_tclass = unsafe { *base.add(payload_offset) };
                    dscp = Some(tos_or_tclass >> 2);
                }
            }
        }
        let step = cmsg_align(hdr.len).max(hdr_size);
        let Some(next_offset) = offset.checked_add(step) else {
            break;
        };
        offset = next_offset;
    }
    (orig_dst, dscp)
}

#[cfg(test)]
mod tproxy_cmsg_tests {
    use super::*;

    fn push_cmsg(buf: &mut Vec<u8>, level: c_int, ty: c_int, payload: &[u8]) {
        let hdr_aligned = cmsg_align(size_of::<CmsgHdr>());
        let cmsg_len = hdr_aligned + payload.len();
        let hdr = CmsgHdr {
            len: cmsg_len,
            level,
            ty,
        };
        let start = buf.len();
        let total_padded = cmsg_align(cmsg_len);
        buf.resize(start + total_padded, 0);
        // SAFETY: `hdr` is POD and `buf[start..]` has at least `size_of::<CmsgHdr>()` bytes.
        unsafe {
            std::ptr::write_unaligned(buf.as_mut_ptr().add(start).cast::<CmsgHdr>(), hdr);
        }
        buf[start + hdr_aligned..start + hdr_aligned + payload.len()].copy_from_slice(payload);
    }

    #[test]
    fn parses_ipv4_origdst_and_one_byte_ip_tos_dscp() {
        let sa = SockaddrIn {
            family: u16::try_from(AF_INET).unwrap(),
            port: 443_u16.to_be(),
            addr: InAddr {
                s_addr: u32::from(Ipv4Addr::new(203, 0, 113, 7)).to_be(),
            },
            zero: [0; 8],
        };
        let mut sa_bytes = [0_u8; size_of::<SockaddrIn>()];
        // SAFETY: `sa` is POD and `sa_bytes` has exact `size_of::<SockaddrIn>()` length.
        unsafe {
            std::ptr::write_unaligned(sa_bytes.as_mut_ptr().cast::<SockaddrIn>(), sa);
        }
        let mut control = Vec::new();
        // Linux kernel emits 1-byte `u8` for `IP_TOS` when `IP_RECVTOS` is enabled.
        let tos: u8 = (46 << 2) | 0b11;
        push_cmsg(&mut control, SOL_IP, IP_TOS, &[tos]);
        push_cmsg(&mut control, SOL_IP, IP_ORIGDSTADDR, &sa_bytes);

        let (orig, dscp) = parse_tproxy_cmsg_bytes(&control);
        assert_eq!(orig, Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 7), 443))));
        assert_eq!(dscp, Some(46));
    }

    #[test]
    fn parses_ipv6_origdst_and_tclass_and_rejects_truncated_cmsg() {
        let ip6 = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 9);
        let sa = SockaddrIn6 {
            family: u16::try_from(AF_INET6).unwrap(),
            port: 8443_u16.to_be(),
            flowinfo: 0,
            addr: In6Addr {
                s6_addr: ip6.octets(),
            },
            scope_id: 0,
        };
        let mut sa_bytes = [0_u8; size_of::<SockaddrIn6>()];
        // SAFETY: `sa` is POD and `sa_bytes` has exact `size_of::<SockaddrIn6>()` length.
        unsafe {
            std::ptr::write_unaligned(sa_bytes.as_mut_ptr().cast::<SockaddrIn6>(), sa);
        }
        let mut control = Vec::new();
        let tclass: c_int = c_int::from((34_u8 << 2) | 0b10);
        push_cmsg(&mut control, SOL_IPV6, IPV6_ORIGDSTADDR, &sa_bytes);
        push_cmsg(&mut control, SOL_IPV6, IPV6_TCLASS, &tclass.to_ne_bytes());

        let (orig, dscp) = parse_tproxy_cmsg_bytes(&control);
        assert_eq!(orig, Some(SocketAddr::V6(SocketAddrV6::new(ip6, 8443, 0, 0))));
        assert_eq!(dscp, Some(34));

        // Truncated cmsg must stop safely and never read out of bounds.
        let truncated = &control[..size_of::<CmsgHdr>() + 2];
        assert_eq!(parse_tproxy_cmsg_bytes(truncated), (None, None));
    }
}

fn unmap_ipv4_mapped(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::V4(SocketAddrV4::new(v4, v6.port())),
            None => SocketAddr::V6(v6),
        },
        SocketAddr::V4(v4) => SocketAddr::V4(v4),
    }
}

fn dummy_ioctl_socket() -> io::Result<OwnedFd> {
    // SAFETY: `socket` creates a fresh kernel descriptor with `SOCK_CLOEXEC` atomically.
    let fd_num = unsafe { socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
    if fd_num < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd_num >= 0` is uniquely owned here.
    let fd = unsafe { OwnedFd::from_raw_fd(fd_num) };
    set_fd_cloexec(fd.as_raw_fd())?;
    Ok(fd)
}

fn make_ifreq(ifname: &str) -> io::Result<IfReq> {
    if ifname.len() >= IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface name exceeds IFNAMSIZ - 1",
        ));
    }
    let mut name_buf = [0_u8; IFNAMSIZ];
    let bytes = ifname.as_bytes();
    if bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface name contains NUL byte",
        ));
    }
    name_buf[..bytes.len()].copy_from_slice(bytes);
    Ok(IfReq {
        ifr_name: name_buf,
        ifr_ifru: IfrIfru { ifru_flags: 0 },
    })
}

fn parse_ifreq_name(ifr: &IfReq) -> io::Result<String> {
    let cstr = CStr::from_bytes_until_nul(&ifr.ifr_name).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "unterminated ifreq interface name",
        )
    })?;
    cstr.to_str()
        .map(str::to_owned)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 interface name"))
}

#[cfg(not(target_os = "android"))]
fn get_if_mtu_with_sock(sock: RawFd, ifname: &str) -> io::Result<u32> {
    let mut ifr = make_ifreq(ifname)?;
    // SAFETY: `sock` is a live `AF_INET` socket and `ifr` is an initialized `IfReq`.
    if unsafe { ioctl(sock, SIOCGIFMTU, &raw mut ifr) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `SIOCGIFMTU` populates `ifr_ifru.ifru_ivalue`.
    let mtu = unsafe { ifr.ifr_ifru.ifru_ivalue };
    u32::try_from(mtu).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "negative mtu"))
}

/// Computes the CIDR prefix length from a Linux `getifaddrs` `ifa_netmask` pointer.
///
/// # Safety
/// `mask_ptr` must be a valid non-null `sockaddr` pointer returned by Linux `getifaddrs`
/// (pointing to `SockaddrIn` when `sa_family == AF_INET`, or `SockaddrIn6` when `AF_INET6`).
#[cfg(not(target_os = "android"))]
unsafe fn netmask_prefix_len(mask_ptr: *const c_void, ip: IpAddr) -> u8 {
    // SAFETY: Caller guarantees `mask_ptr` points to a readable libc `sockaddr`.
    let family = i32::from(unsafe { std::ptr::read_unaligned(mask_ptr.cast::<c_ushort>()) });
    if ip.is_ipv4() && family == AF_INET {
        // SAFETY: `family == AF_INET` implies `mask_ptr` points to a `SockaddrIn` on Linux.
        let raw = unsafe { std::ptr::read_unaligned(mask_ptr.cast::<SockaddrIn>()) };
        return u8::try_from(u32::from_be(raw.addr.s_addr).leading_ones()).unwrap_or(32);
    }
    if ip.is_ipv6() && family == AF_INET6 {
        // SAFETY: `family == AF_INET6` implies `mask_ptr` points to a `SockaddrIn6` on Linux.
        let raw = unsafe { std::ptr::read_unaligned(mask_ptr.cast::<SockaddrIn6>()) };
        return u8::try_from(u128::from_be_bytes(raw.addr.s6_addr).leading_ones()).unwrap_or(128);
    }
    if ip.is_ipv4() { 32 } else { 128 }
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum LinuxSocketRank {
    Exact = 0,
    LocalOnly = 1,
    WildcardUdp = 2,
    ListenFallback = 3,
}

fn find_best_proc_net_entry(
    tables: &[&str],
    transport: crate::SocketTransport,
    source: SocketAddr,
    destination: Option<SocketAddr>,
) -> Option<(LinuxSocketRank, u32, u64)> {
    let mut best: Option<(LinuxSocketRank, u32, u64)> = None;
    for path in tables {
        let Ok(contents) = std::fs::read_to_string(path) else {
            continue;
        };
        for line in contents.lines().skip(1) {
            let mut cols = line.split_ascii_whitespace();
            let Some(_sl) = cols.next() else { continue };
            let Some(local_raw) = cols.next() else { continue };
            let Some(rem_raw) = cols.next() else { continue };
            let Some(state_hex) = cols.next() else { continue };
            let Some(_queues) = cols.next() else { continue };
            let Some(_tr) = cols.next() else { continue };
            let Some(_retrans) = cols.next() else { continue };
            let Some(uid_str) = cols.next() else { continue };
            let Some(_timeout) = cols.next() else { continue };
            let Some(inode_str) = cols.next() else { continue };

            let Some((local_ip, local_port)) = parse_proc_net_addr(local_raw) else {
                continue;
            };
            if local_port != source.port() {
                continue;
            }
            let Some((remote_ip, remote_port)) = parse_proc_net_addr(rem_raw) else {
                continue;
            };
            let Ok(uid) = uid_str.parse::<u32>() else {
                continue;
            };
            let Ok(inode) = inode_str.parse::<u64>() else {
                continue;
            };

            let rank = match transport {
                crate::SocketTransport::Tcp => {
                    if local_ip != source.ip() {
                        continue;
                    }
                    if state_hex == "0A" {
                        LinuxSocketRank::ListenFallback
                    } else if let Some(dst) = destination {
                        if remote_ip == dst.ip() && remote_port == dst.port() {
                            LinuxSocketRank::Exact
                        } else {
                            continue;
                        }
                    } else {
                        LinuxSocketRank::LocalOnly
                    }
                }
                crate::SocketTransport::Udp => {
                    if local_ip == source.ip() {
                        if destination
                            .is_some_and(|dst| remote_ip == dst.ip() && remote_port == dst.port())
                        {
                            LinuxSocketRank::Exact
                        } else {
                            LinuxSocketRank::LocalOnly
                        }
                    } else if local_ip.is_unspecified() {
                        LinuxSocketRank::WildcardUdp
                    } else {
                        continue;
                    }
                }
            };

            if inode == 0 && best.is_some_and(|(_, _, best_inode)| best_inode > 0) {
                continue;
            }
            if best.is_none_or(|(best_rank, _, best_inode)| {
                rank < best_rank || (rank == best_rank && best_inode == 0 && inode > 0)
            }) {
                best = Some((rank, uid, inode));
            }
        }
    }
    best
}

pub(crate) fn find_linux_socket_process_owner(
    transport: crate::SocketTransport,
    source: SocketAddr,
    destination: Option<SocketAddr>,
) -> Option<crate::SocketProcessOwner> {
    let tables: &[&str] = match transport {
        crate::SocketTransport::Tcp => match source.ip() {
            IpAddr::V4(_) => &["/proc/net/tcp", "/proc/net/tcp6"],
            IpAddr::V6(_) => &["/proc/net/tcp6"],
        },
        crate::SocketTransport::Udp => match source.ip() {
            IpAddr::V4(_) => &["/proc/net/udp", "/proc/net/udp6"],
            IpAddr::V6(_) => &["/proc/net/udp6"],
        },
    };

    let (_, uid, inode) = find_best_proc_net_entry(tables, transport, source, destination)?;
    let mut owner = crate::SocketProcessOwner {
        os_uid: Some(uid),
        ..Default::default()
    };

    if inode > 0
        && let Some(pid) = find_pid_by_socket_inode(inode)
    {
        owner.pid = Some(pid);
        if let Ok(exe) = std::fs::read_link(format!("/proc/{pid}/exe")) {
            let raw = exe.to_string_lossy();
            let cleaned = raw.strip_suffix(" (deleted)").unwrap_or(&raw).to_owned();
            if !cleaned.is_empty() {
                owner.process_name = crate::extract_process_name(&cleaned, false);
                owner.process_path = Some(cleaned);
            }
        }
        if owner.process_name.is_none()
            && let Ok(comm) = std::fs::read_to_string(format!("/proc/{pid}/comm"))
        {
            let trimmed = comm.trim();
            if !trimmed.is_empty() {
                owner.process_name = Some(trimmed.to_owned());
            }
        }
        #[cfg(target_os = "android")]
        {
            owner.package_name = resolve_android_package_name(pid, uid);
        }
    }

    #[cfg(not(target_os = "android"))]
    {
        owner.os_user = resolve_linux_username(uid);
    }

    Some(owner)
}

fn parse_proc_net_addr(token: &str) -> Option<(IpAddr, u16)> {
    let (ip_hex, port_hex) = token.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let ip = match ip_hex.len() {
        8 => {
            let word = u32::from_str_radix(ip_hex, 16).ok()?;
            IpAddr::V4(Ipv4Addr::from(word.to_ne_bytes()))
        }
        32 => {
            let mut bytes = [0_u8; 16];
            for (idx, dst) in bytes.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                let start = idx * 8;
                let word = u32::from_str_radix(&ip_hex[start..start + 8], 16).ok()?;
                *dst = word.to_ne_bytes();
            }
            IpAddr::V6(Ipv6Addr::from(bytes)).to_canonical()
        }
        _ => return None,
    };
    Some((ip, port))
}

fn pid_owns_socket_inode(fd_dir: &std::path::Path, target: &str) -> bool {
    let Ok(fds) = std::fs::read_dir(fd_dir) else {
        return false;
    };
    for fd_entry in fds.flatten() {
        if let Ok(link) = std::fs::read_link(fd_entry.path())
            && link.to_string_lossy() == target
        {
            return true;
        }
    }
    false
}

fn find_pid_by_socket_inode(inode: u64) -> Option<u32> {
    let target = format!("socket:[{inode}]");
    let self_pid = std::process::id();
    // Probe the current process first so self-owned sockets avoid a full
    // `/proc/<pid>/fd` scan under heavy parallel FD churn.
    if pid_owns_socket_inode(std::path::Path::new("/proc/self/fd"), &target) {
        return Some(self_pid);
    }
    let entries = std::fs::read_dir("/proc").ok()?;
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(pid_str) = file_name.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if pid == self_pid {
            continue;
        }
        if pid_owns_socket_inode(&entry.path().join("fd"), &target) {
            return Some(pid);
        }
    }
    None
}

#[cfg(target_os = "android")]
fn resolve_android_package_name(pid: u32, uid: u32) -> Option<String> {
    if let Ok(raw) = std::fs::read(format!("/proc/{pid}/cmdline")) {
        let first = raw.split(|&b| b == 0).next().unwrap_or(&[]);
        if let Ok(text) = std::str::from_utf8(first) {
            let pkg = text.split(':').next().unwrap_or(text).trim();
            if !pkg.is_empty() && !pkg.contains('/') && pkg.contains('.') {
                return Some(pkg.to_owned());
            }
        }
    }
    let app_id = uid % 100_000;
    let packages = std::fs::read_to_string("/data/system/packages.list").ok()?;
    for line in packages.lines() {
        let mut parts = line.split_ascii_whitespace();
        let Some(pkg) = parts.next() else { continue };
        let Some(uid_str) = parts.next() else { continue };
        if uid_str.parse::<u32>().ok() == Some(app_id) && !pkg.is_empty() {
            return Some(pkg.to_owned());
        }
    }
    None
}

#[cfg(not(target_os = "android"))]
fn resolve_linux_username(uid: u32) -> Option<String> {
    crate::lookup_passwd_user(uid).or_else(|| getpwuid_name(uid))
}

#[cfg(not(target_os = "android"))]
#[repr(C)]
struct RawPasswd {
    pw_name: *const c_char,
    _rest: [usize; 16],
}

#[cfg(not(target_os = "android"))]
unsafe extern "C" {
    fn getpwuid_r(
        uid: c_uint,
        pwd: *mut RawPasswd,
        buf: *mut c_char,
        buflen: usize,
        result: *mut *mut RawPasswd,
    ) -> c_int;
}

#[cfg(not(target_os = "android"))]
fn getpwuid_name(uid: u32) -> Option<String> {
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
        // SAFETY: `getpwuid_r` succeeded with non-null `result` and `pw_name` points to a
        // NUL-terminated C string inside `buf`.
        let name = unsafe { CStr::from_ptr(pwd.pw_name) }.to_str().ok()?;
        return (!name.is_empty()).then(|| name.to_owned());
    }
    None
}

static ENTERED_UNPRIVILEGED_USERNS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Privilege & user-namespace status for Linux `general.networkNamespaces`.
#[allow(
    clippy::struct_excessive_bools,
    reason = "each boolean describes an independent Linux capability or user-namespace privilege state"
)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LinuxUsernsPrivilegeState {
    pub euid: u32,
    pub egid: u32,
    pub cap_eff: u64,
    pub threads: u32,
    pub has_cap_sys_admin: bool,
    pub has_partial_caps_without_sys_admin: bool,
    pub is_completely_unprivileged: bool,
    pub in_unprivileged_userns: bool,
}

/// Probes `/proc/self/status`, `/proc/self/setgroups`, and `/proc/self/uid_map` to determine
/// whether this process holds host `CAP_SYS_ADMIN`, partial caps, or runs in an unprivileged userns.
///
/// # Errors
/// Returns an OS I/O error if `/proc/self/status` cannot be read.
pub fn probe_linux_userns_state() -> io::Result<LinuxUsernsPrivilegeState> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    let mut cap_eff: Option<u64> = None;
    let mut threads: u32 = 1;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("CapEff:")
            && let Ok(val) = u64::from_str_radix(rest.trim(), 16)
        {
            cap_eff = Some(val);
        } else if let Some(rest) = line.strip_prefix("Threads:")
            && let Ok(n) = rest.trim().parse::<u32>()
        {
            threads = n;
        }
    }
    let cap_eff = cap_eff.unwrap_or(0);
    let euid = effective_uid();
    // SAFETY: `getegid` is always safe and cannot fail.
    let effective_gid = unsafe { getegid() };
    let cap_sys_admin = (cap_eff & (1_u64 << 21)) != 0;

    let setgroups_deny =
        std::fs::read_to_string("/proc/self/setgroups").is_ok_and(|s| s.trim() == "deny");
    let uid_map_single = std::fs::read_to_string("/proc/self/uid_map").is_ok_and(|s| {
        let lines: Vec<&str> = s.lines().filter(|l| !l.trim().is_empty()).collect();
        lines.len() == 1
            && lines[0]
                .split_ascii_whitespace()
                .nth(2)
                .is_some_and(|len| len == "1")
    });
    let in_unprivileged_userns = ENTERED_UNPRIVILEGED_USERNS
        .load(std::sync::atomic::Ordering::Acquire)
        || (setgroups_deny && uid_map_single);
    let has_cap_sys_admin = cap_sys_admin && !in_unprivileged_userns;
    let is_completely_unprivileged = !in_unprivileged_userns && euid != 0 && cap_eff == 0;
    let has_partial_caps_without_sys_admin =
        !in_unprivileged_userns && !cap_sys_admin && (euid != 0 && cap_eff != 0);

    Ok(LinuxUsernsPrivilegeState {
        euid,
        egid: effective_gid,
        cap_eff,
        threads,
        has_cap_sys_admin,
        has_partial_caps_without_sys_admin,
        is_completely_unprivileged,
        in_unprivileged_userns,
    })
}

/// Enters an unprivileged `CLONE_NEWUSER` sandbox on the single-threaded main thread,
/// mapping current UID/GID 1:1 while deliberately **not** calling `CLONE_NEWNET` on the main process.
///
/// # Errors
/// Returns an error if the process is ineligible, multi-threaded, or `unshare`/map writes fail.
pub fn enter_unprivileged_userns_main_thread() -> io::Result<()> {
    let state = probe_linux_userns_state()?;
    if state.has_cap_sys_admin || state.in_unprivileged_userns {
        return Ok(());
    }
    if state.has_partial_caps_without_sys_admin {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cannot enter unprivileged CLONE_NEWUSER with partial Linux capabilities and no CAP_SYS_ADMIN",
        ));
    }
    if !state.is_completely_unprivileged {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "process is not eligible for unprivileged CLONE_NEWUSER sandbox",
        ));
    }
    if state.threads > 1 {
        return Err(io::Error::other(
            "unprivileged CLONE_NEWUSER must execute while main process has only 1 thread",
        ));
    }
    let uid = state.euid;
    let gid = state.egid;
    // SAFETY: Verified single-threaded above; `unshare(CLONE_NEWUSER)` creates a user namespace.
    if unsafe { unshare(CLONE_NEWUSER) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if let Err(err) = std::fs::write("/proc/self/setgroups", b"deny") {
        // Ignore ENOENT on older kernels without setgroups.
        if err.kind() != io::ErrorKind::NotFound {
            return Err(err);
        }
    }
    std::fs::write("/proc/self/uid_map", format!("{uid} {uid} 1\n"))?;
    std::fs::write("/proc/self/gid_map", format!("{gid} {gid} 1\n"))?;
    ENTERED_UNPRIVILEGED_USERNS.store(true, std::sync::atomic::Ordering::Release);
    Ok(())
}

/// Verifies `netns` can be entered via `setns(CLONE_NEWNET)` from the current user namespace.
///
/// # Errors
/// Returns an OS I/O error if `setns` fails on the helper thread.
pub fn verify_netns_compatible_with_current_userns(netns: BorrowedFd<'_>) -> io::Result<()> {
    run_in_netns_fd(netns, || Ok(()))
}

/// Pure-syscall netns holder child process handle (no `/bin/cat` external dependency).
#[derive(Debug)]
pub struct NetnsHolderProcess {
    pid: u32,
    keepalive_write_fd: Option<OwnedFd>,
}

impl NetnsHolderProcess {
    #[must_use]
    pub const fn pid(&self) -> u32 {
        self.pid
    }
}

impl Drop for NetnsHolderProcess {
    fn drop(&mut self) {
        self.terminate();
    }
}

impl NetnsHolderProcess {
    pub fn terminate(&mut self) {
        drop(self.keepalive_write_fd.take());
        let pid_c = c_int::try_from(self.pid).unwrap_or(-1);
        if pid_c <= 0 {
            return;
        }
        let mut status: c_int = 0;
        for _ in 0..20 {
            // SAFETY: `pid_c > 0` is our unreaped child process and `status` is a valid out-pointer.
            let waited = unsafe { waitpid(pid_c, &raw mut status, WNOHANG) };
            if waited == pid_c {
                self.pid = 0;
                return;
            }
            if waited < 0 {
                let err = io::Error::last_os_error().raw_os_error();
                if err == Some(EINTR) {
                    continue;
                }
                if err == Some(ECHILD) {
                    self.pid = 0;
                }
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        // SAFETY: `pid_c` has not yet been reaped, so it still belongs to our child process table
        // entry and cannot have been recycled by the kernel.
        unsafe {
            let _ = kill(pid_c, SIGKILL);
        }
        loop {
            // SAFETY: Reaping `pid_c` with blocking `waitpid` (retrying on `EINTR`) prevents zombies.
            let waited = unsafe { waitpid(pid_c, &raw mut status, 0) };
            if waited < 0 && io::Error::last_os_error().raw_os_error() == Some(EINTR) {
                continue;
            }
            break;
        }
        self.pid = 0;
    }
}

/// Spawns an isolated minimal child process inside `netns` that holds `/proc/<pid>/ns/net` alive
/// until the returned [`NetnsHolderProcess`] is dropped (closing the keepalive pipe) or parent dies.
///
/// # Errors
/// Returns an error if entering `netns`, creating the keepalive pipe, or `fork` fails.
pub fn spawn_netns_holder_process(netns: BorrowedFd<'_>) -> io::Result<NetnsHolderProcess> {
    let raw_tuple = run_in_netns_fd(netns, || {
        let mut pipe_fds: [c_int; 2] = [-1, -1];
        // SAFETY: `pipe_fds` has 2 writable `c_int` slots for `pipe2`.
        if unsafe { pipe2(pipe_fds.as_mut_ptr(), O_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: On the child branch (`pid == 0`), only async-signal-safe raw syscalls
        // (`close`, `read`, `_exit`) are executed — no Rust allocator or locks are touched.
        let pid = unsafe { fork() };
        if pid < 0 {
            let err = io::Error::last_os_error();
            // SAFETY: Both pipe ends are freshly created valid FDs closed once on `fork` failure.
            unsafe {
                let _ = close(pipe_fds[0]);
                let _ = close(pipe_fds[1]);
            }
            return Err(err);
        }
        if pid == 0 {
            // Child process: async-signal-safe syscalls only until _exit(0).
            // Parent death terminates the child via keepalive pipe EOF (without PR_SET_PDEATHSIG
            // firing prematurely when the short-lived `run_in_netns_fd` helper thread exits).
            // SAFETY: Only async-signal-safe syscalls operate on the inherited pipe FDs and stack byte.
            unsafe {
                let _ = close(pipe_fds[1]);
                let mut byte = 0_u8;
                loop {
                    let n = read(pipe_fds[0], (&raw mut byte).cast::<c_void>(), 1);
                    if n == 0 {
                        break;
                    }
                    if n < 0 {
                        if io::Error::last_os_error().raw_os_error() == Some(EINTR) {
                            continue;
                        }
                        break;
                    }
                }
                let _ = close(pipe_fds[0]);
                _exit(0);
            }
        }
        // SAFETY: Parent closes unused read end and takes unique ownership of write end.
        unsafe {
            let _ = close(pipe_fds[0]);
        }
        // SAFETY: `pipe_fds[1]` is a valid open write-end FD uniquely owned here.
        let write_fd = unsafe { OwnedFd::from_raw_fd(pipe_fds[1]) };
        Ok((pid.cast_unsigned(), write_fd))
    })?;
    Ok(NetnsHolderProcess {
        pid: raw_tuple.0,
        keepalive_write_fd: Some(raw_tuple.1),
    })
}

/// Returns true iff `pid` is a non-zombie live process whose `/proc/<pid>/ns/net` inode matches `netns`.
#[must_use]
pub fn is_holder_alive_in_netns(pid: u32, netns: BorrowedFd<'_>) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    if pid == 0 {
        return false;
    }
    let Ok(stat_txt) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    let Some(after_comm) = stat_txt.rfind(')') else {
        return false;
    };
    let Some(proc_state) = stat_txt[after_comm + 1..].trim_start().chars().next() else {
        return false;
    };
    if proc_state == 'Z' || proc_state == 'X' {
        return false;
    }
    let Ok(ns_dup) = dup_fd_cloexec(netns.as_raw_fd(), 3) else {
        return false;
    };
    let ns_file = std::fs::File::from(ns_dup);
    let Ok(expected_meta) = ns_file.metadata() else {
        return false;
    };
    let Ok(proc_ns_meta) = std::fs::metadata(format!("/proc/{pid}/ns/net")) else {
        return false;
    };
    proc_ns_meta.dev() == expected_meta.dev() && proc_ns_meta.ino() == expected_meta.ino()
}

/// Binds a Linux/Android abstract `AF_UNIX` stream listener using `sun_path` starting with `\0`.
///
/// # Errors
/// Returns an error if `sun_path_with_leading_nul` is malformed or `socket`/`bind`/`listen` fails.
pub fn bind_abstract_unix_listener(
    sun_path_with_leading_nul: &[u8],
    backlog: i32,
) -> io::Result<std::os::unix::net::UnixListener> {
    if sun_path_with_leading_nul.len() < 2
        || sun_path_with_leading_nul.len() > 108
        || sun_path_with_leading_nul[0] != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "abstract unix socket sun_path must start with NUL and be 2..=108 bytes",
        ));
    }
    // SAFETY: `socket` creates a fresh `AF_UNIX` descriptor with `SOCK_CLOEXEC` atomically.
    let fd_num = unsafe { socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0) };
    if fd_num < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd_num >= 0` is uniquely owned here.
    let fd = unsafe { OwnedFd::from_raw_fd(fd_num) };
    set_fd_cloexec(fd.as_raw_fd())?;
    set_fd_nonblocking(fd.as_raw_fd(), true)?;

    let mut addr = SockaddrUn {
        sun_family: u16::try_from(AF_UNIX).unwrap_or(1),
        sun_path: [0_u8; 108],
    };
    addr.sun_path[..sun_path_with_leading_nul.len()].copy_from_slice(sun_path_with_leading_nul);
    let addr_len = u32::try_from(
        std::mem::offset_of!(SockaddrUn, sun_path) + sun_path_with_leading_nul.len(),
    )
    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "sockaddr_un length overflow"))?;
    // SAFETY: `addr` is initialized for `addr_len` bytes (`<= size_of::<SockaddrUn>()`).
    if unsafe { bind(fd.as_raw_fd(), (&raw const addr).cast::<c_void>(), addr_len) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a bound `AF_UNIX` stream socket owned by `fd`.
    if unsafe { listen(fd.as_raw_fd(), backlog.max(16)) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(std::os::unix::net::UnixListener::from(fd))
}

/// Connects a nonblocking Linux/Android abstract `AF_UNIX` stream socket using `sun_path` starting with `\0`.
///
/// # Errors
/// Returns an error if `sun_path_with_leading_nul` is malformed or `socket`/`connect` fails.
pub fn connect_abstract_unix_stream(
    sun_path_with_leading_nul: &[u8],
    rx_buffer_bytes: Option<usize>,
    tx_buffer_bytes: Option<usize>,
) -> io::Result<std::os::unix::net::UnixStream> {
    if sun_path_with_leading_nul.len() < 2
        || sun_path_with_leading_nul.len() > 108
        || sun_path_with_leading_nul[0] != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "abstract unix socket sun_path must start with NUL and be 2..=108 bytes",
        ));
    }
    // SAFETY: `socket` creates a fresh `AF_UNIX` descriptor with `SOCK_CLOEXEC` atomically.
    let fd_num = unsafe { socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0) };
    if fd_num < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd_num >= 0` is uniquely owned here.
    let fd = unsafe { OwnedFd::from_raw_fd(fd_num) };
    set_fd_cloexec(fd.as_raw_fd())?;
    set_fd_nonblocking(fd.as_raw_fd(), true)?;

    if let Some(rx) = rx_buffer_bytes.filter(|&v| v > 0) {
        let bytes = c_int::try_from(rx).unwrap_or(c_int::MAX);
        let _ = set_sockopt_int(fd.as_raw_fd(), SOL_SOCKET, SO_RCVBUF, bytes);
    }
    if let Some(tx) = tx_buffer_bytes.filter(|&v| v > 0) {
        let bytes = c_int::try_from(tx).unwrap_or(c_int::MAX);
        let _ = set_sockopt_int(fd.as_raw_fd(), SOL_SOCKET, SO_SNDBUF, bytes);
    }

    let mut addr = SockaddrUn {
        sun_family: u16::try_from(AF_UNIX).unwrap_or(1),
        sun_path: [0_u8; 108],
    };
    addr.sun_path[..sun_path_with_leading_nul.len()].copy_from_slice(sun_path_with_leading_nul);
    let addr_len = u32::try_from(
        std::mem::offset_of!(SockaddrUn, sun_path) + sun_path_with_leading_nul.len(),
    )
    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "sockaddr_un length overflow"))?;
    loop {
        // SAFETY: `addr` is initialized for `addr_len` bytes (`<= size_of::<SockaddrUn>()`).
        let rc = unsafe { connect(fd.as_raw_fd(), (&raw const addr).cast::<c_void>(), addr_len) };
        if rc == 0 {
            break;
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(EINTR) {
            continue;
        }
        if err.raw_os_error() != Some(EINPROGRESS) {
            return Err(err);
        }
        break;
    }
    Ok(std::os::unix::net::UnixStream::from(fd))
}

/// Queries the peer UID on a connected `AF_UNIX` stream socket via `SO_PEERCRED`.
///
/// # Errors
/// Returns an error if `getsockopt(SO_PEERCRED)` fails or returns a truncated payload.
pub fn unix_stream_peer_uid(fd: RawFd) -> io::Result<u32> {
    let mut cred = RawUCred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = u32::try_from(size_of::<RawUCred>()).unwrap_or(12);
    // SAFETY: `cred` is writable for `len` bytes (`size_of::<RawUCred>()`) and `len` is in/out.
    let rc = unsafe {
        getsockopt(
            fd,
            SOL_SOCKET,
            SO_PEERCRED,
            (&raw mut cred).cast::<c_void>(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if !usize::try_from(len).is_ok_and(|n| n >= size_of::<RawUCred>()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short SO_PEERCRED payload",
        ));
    }
    Ok(cred.uid)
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
    let secs = unix_ms / 1000;
    let rem_ms = unix_ms % 1000;
    #[cfg(target_pointer_width = "32")]
    {
        // Prefer Linux 5.1+ `clock_settime64` directly: uses the fixed 64-bit
        // `__kernel_timespec` layout on both 32-bit musl 1.2+ (time64) and
        // 32-bit glibc/Android, avoiding Y2038 truncation and libc ABI drift.
        let ts64 = KernelTimespec64 {
            tv_sec: secs,
            tv_nsec: rem_ms * 1_000_000,
        };
        // SAFETY: `ts64` is a fully initialized `__kernel_timespec` passed by const pointer.
        if unsafe { syscall(SYS_CLOCK_SETTIME64, CLOCK_REALTIME, &raw const ts64) } == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Unsupported {
            return Err(err);
        }
    }
    let tv_sec = RawTimeT::try_from(secs)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "timestamp overflow"))?;
    let nanos = RawTimespecNsec::try_from(rem_ms * 1_000_000)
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

/// Reads current resident set size (bytes) from `/proc/self/status` `VmRSS`.
#[must_use]
pub fn process_rss_bytes() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kib = rest.split_ascii_whitespace().next()?.parse::<u64>().ok()?;
            return Some(kib.saturating_mul(1024));
        }
    }
    None
}

/// Counts currently open file descriptors from `/proc/self/fd`.
#[must_use]
pub fn process_open_fds() -> Option<u64> {
    let path = "/proc/self/fd";
    let count = std::fs::metadata(path).ok()?.len();
    // Linux 6.2 and newer expose the FD count as the directory size.
    if count != 0 {
        return Some(count);
    }

    // Older kernels require enumeration, which opens one FD of its own.
    crate::count_descriptor_directory(path)
}

fn apply_linux_tcp_tuning_fd(
    fd: RawFd,
    options: &crate::SocketTuningOptions<'_>,
    is_listener: bool,
    warnings: &mut Vec<String>,
) {
    if let Some(nodelay) = options.tcp_no_delay
        && let Err(err) = set_sockopt_int(fd, SOL_TCP, TCP_NODELAY, c_int::from(nodelay))
    {
        warnings.push(format!("TCP_NODELAY({nodelay}) degraded: {err}"));
    }
    if let Some((idle, interval)) = options.tcp_keep_alive {
        let idle_i = c_int::try_from(idle.max(1)).unwrap_or(c_int::MAX);
        let int_i = c_int::try_from(interval.max(1)).unwrap_or(c_int::MAX);
        for (level, option, value, name) in [
            (SOL_SOCKET, SO_KEEPALIVE, 1, "SO_KEEPALIVE"),
            (SOL_TCP, TCP_KEEPIDLE, idle_i, "TCP_KEEPIDLE"),
            (SOL_TCP, TCP_KEEPINTVL, int_i, "TCP_KEEPINTVL"),
        ] {
            if let Err(err) = set_sockopt_int(fd, level, option, value) {
                warnings.push(format!("{name}({value}) degraded: {err}"));
            }
        }
    }
    if options.tcp_fast_open {
        if is_listener {
            let qlen = if options.tcp_fast_open_queue_length == 0 {
                4096
            } else {
                c_int::try_from(options.tcp_fast_open_queue_length).unwrap_or(4096)
            };
            if let Err(err) = set_sockopt_int(fd, SOL_TCP, TCP_FASTOPEN, qlen) {
                warnings.push(format!("TCP_FASTOPEN({qlen}) degraded: {err}"));
            }
        } else if let Err(err) = set_sockopt_int(fd, SOL_TCP, TCP_FASTOPEN_CONNECT, 1) {
            warnings.push(format!("TCP_FASTOPEN_CONNECT degraded: {err}"));
        }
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
                        SOL_TCP,
                        TCP_CONGESTION,
                        bytes.as_ptr().cast::<c_void>(),
                        len,
                    )
                };
                if rc != 0 {
                    let err = io::Error::last_os_error();
                    warnings.push(format!("TCP_CONGESTION '{cc}' degraded: {err}"));
                }
            }
            Err(_) => warnings.push("invalid tcpCongestion containing NUL".to_owned()),
        }
    }
    if options.tcp_user_timeout_ms > 0 {
        let ms = c_int::try_from(options.tcp_user_timeout_ms).unwrap_or(c_int::MAX);
        if let Err(err) = set_sockopt_int(fd, SOL_TCP, TCP_USER_TIMEOUT, ms) {
            warnings.push(format!("TCP_USER_TIMEOUT({ms}) degraded: {err}"));
        }
    }
    if options.tcp_window_clamp > 0 {
        let clamp = c_int::try_from(options.tcp_window_clamp).unwrap_or(c_int::MAX);
        if let Err(err) = set_sockopt_int(fd, SOL_TCP, TCP_WINDOW_CLAMP, clamp) {
            warnings.push(format!("TCP_WINDOW_CLAMP({clamp}) degraded: {err}"));
        }
    }
    if options.tcp_max_seg > 0 {
        let mss = c_int::try_from(options.tcp_max_seg).unwrap_or(c_int::MAX);
        if let Err(err) = set_sockopt_int(fd, SOL_TCP, TCP_MAXSEG, mss) {
            warnings.push(format!("TCP_MAXSEG({mss}) degraded: {err}"));
        }
    }
}

/// Applies full Linux/Android `SocketTuningOptions` to a socket file descriptor.
///
/// For degradable options (`SO_REUSEPORT`, TCP keepalive, TFO, congestion, user timeout,
/// window clamp, MSS, UDP DF), kernel errors become warnings rather than hard errors.
///
/// # Errors
/// Returns an OS I/O error if mandatory socket options (`SO_MARK`, `SO_BINDTODEVICE`, `IP_TRANSPARENT`, etc.) fail.
pub fn apply_linux_socket_tuning_fd(
    fd: RawFd,
    options: &crate::SocketTuningOptions<'_>,
    is_listener: bool,
) -> io::Result<Vec<String>> {
    let mut warnings = Vec::new();
    let legacy = LinuxSocketOptions {
        bind_interface: options.bind_interface,
        routing_mark: options.routing_mark,
        reuse_addr: options.reuse_addr,
        reuse_port: false,
        transparent: options.transparent,
        recv_origdst: options.recv_origdst,
        ipv6_only: options.ipv6_only,
    };
    apply_socket_options_fd(fd, &legacy, options.is_ipv6)?;

    if options.reuse_port
        && let Err(err) = set_sockopt_int(fd, SOL_SOCKET, SO_REUSEPORT, 1)
    {
        warnings.push(format!("SO_REUSEPORT unsupported on Linux socket: {err}"));
    }
    if options.routing_table.is_some() {
        warnings.push("routingTable (SO_SETFIB) is unsupported on Linux; ignored".to_owned());
    }
    if options.freebind {
        let _ = if options.is_ipv6 {
            set_sockopt_int(fd, SOL_IPV6, IPV6_FREEBIND, 1)
        } else {
            set_sockopt_int(fd, SOL_IP, IP_FREEBIND, 1)
        };
    }
    if options.bind_address_no_port && options.is_tcp && !is_listener {
        let _ = set_sockopt_int(fd, SOL_IP, IP_BIND_ADDRESS_NO_PORT, 1);
    }
    if let Some(rx) = options.rx_buffer_bytes.filter(|&v| v > 0) {
        let bytes = c_int::try_from(rx).unwrap_or(c_int::MAX);
        if let Err(err) = set_sockopt_int(fd, SOL_SOCKET, SO_RCVBUF, bytes) {
            warnings.push(format!("SO_RCVBUF({bytes}) ignored: {err}"));
        }
    }
    if let Some(tx) = options.tx_buffer_bytes.filter(|&v| v > 0) {
        let bytes = c_int::try_from(tx).unwrap_or(c_int::MAX);
        if let Err(err) = set_sockopt_int(fd, SOL_SOCKET, SO_SNDBUF, bytes) {
            warnings.push(format!("SO_SNDBUF({bytes}) ignored: {err}"));
        }
    }
    if !options.is_tcp
        && let Some(frag) = options.udp_fragment
    {
        let (level, opt, val) = if options.is_ipv6 {
            (
                SOL_IPV6,
                IPV6_MTU_DISCOVER,
                if frag {
                    IPV6_PMTUDISC_WANT
                } else {
                    IPV6_PMTUDISC_DO
                },
            )
        } else {
            (
                SOL_IP,
                IP_MTU_DISCOVER,
                if frag {
                    IP_PMTUDISC_WANT
                } else {
                    IP_PMTUDISC_DO
                },
            )
        };
        if let Err(err) = set_sockopt_int(fd, level, opt, val) {
            warnings.push(format!("udpFragment MTU discover unsupported: {err}"));
        }
    }
    if options.is_tcp {
        apply_linux_tcp_tuning_fd(fd, options, is_listener, &mut warnings);
    }
    Ok(warnings)
}

/// Binds a Linux/Android TCP listener with full `SocketTuningOptions`, including `IPPROTO_MPTCP`.
///
/// # Errors
/// Returns an OS I/O error if `socket`, mandatory tuning options, `bind`, or `listen` fails.
pub fn bind_linux_tcp_listener_tuned(
    addr: SocketAddr,
    options: &crate::SocketTuningOptions<'_>,
    backlog: i32,
) -> io::Result<(std::net::TcpListener, Vec<String>)> {
    let domain = if addr.is_ipv6() { AF_INET6 } else { AF_INET };
    let mut warnings = Vec::new();
    let fd_num = if options.tcp_multi_path {
        // SAFETY: `socket` creates a fresh MPTCP descriptor with `SOCK_CLOEXEC` atomically.
        let mptcp_fd = unsafe { socket(domain, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_MPTCP) };
        if mptcp_fd < 0 {
            let err = io::Error::last_os_error();
            warnings.push(format!("tcpMultiPath (MPTCP) degraded to TCP: {err}"));
            // SAFETY: Fallback to standard TCP socket with `SOCK_CLOEXEC`.
            unsafe { socket(domain, SOCK_STREAM | SOCK_CLOEXEC, 0) }
        } else {
            mptcp_fd
        }
    } else {
        // SAFETY: `socket` creates a fresh TCP descriptor with `SOCK_CLOEXEC` atomically.
        unsafe { socket(domain, SOCK_STREAM | SOCK_CLOEXEC, 0) }
    };
    if fd_num < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd_num >= 0` is uniquely owned here.
    let fd = unsafe { OwnedFd::from_raw_fd(fd_num) };
    set_fd_cloexec(fd.as_raw_fd())?;
    let opt_warnings = apply_linux_socket_tuning_fd(fd.as_raw_fd(), options, true)?;
    warnings.extend(opt_warnings);
    bind_raw_addr(fd.as_raw_fd(), addr)?;
    // SAFETY: `fd` is a bound TCP socket owned by `fd`.
    if unsafe { listen(fd.as_raw_fd(), backlog.max(16)) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let listener = std::net::TcpListener::from(fd);
    listener.set_nonblocking(true)?;
    Ok((listener, warnings))
}

/// Binds a Linux/Android UDP listener with full `SocketTuningOptions`.
///
/// # Errors
/// Returns an OS I/O error if `socket`, mandatory tuning options, or `bind` fails.
pub fn bind_linux_udp_listener_tuned(
    addr: SocketAddr,
    options: &crate::SocketTuningOptions<'_>,
) -> io::Result<(std::net::UdpSocket, Vec<String>)> {
    let domain = if addr.is_ipv6() { AF_INET6 } else { AF_INET };
    // SAFETY: `socket` creates a fresh UDP descriptor with `SOCK_CLOEXEC` atomically.
    let fd_num = unsafe { socket(domain, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
    if fd_num < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd_num >= 0` is uniquely owned here.
    let fd = unsafe { OwnedFd::from_raw_fd(fd_num) };
    set_fd_cloexec(fd.as_raw_fd())?;
    let warnings = apply_linux_socket_tuning_fd(fd.as_raw_fd(), options, true)?;
    bind_raw_addr(fd.as_raw_fd(), addr)?;
    let udp = std::net::UdpSocket::from(fd);
    udp.set_nonblocking(true)?;
    Ok((udp, warnings))
}

/// Queries unsent bytes queued in the Linux TCP send buffer via `TIOCOUTQ` (`SIOCOUTQ`).
#[must_use]
pub fn linux_socket_outq_bytes(fd: RawFd) -> Option<u32> {
    let mut unsent: c_int = 0;
    // SAFETY: `TIOCOUTQ` writes a `c_int` byte count into `unsent`.
    let rc = unsafe { ioctl(fd, TIOCOUTQ, &raw mut unsent) };
    (rc == 0 && unsent >= 0).then(|| unsent.cast_unsigned())
}

/// Opens a nonblocking CLOEXEC Linux `AF_INET`/`AF_INET6` stream socket using `IPPROTO_MPTCP`.
///
/// # Errors
/// Returns an OS I/O error if `socket`, `CLOEXEC`, or nonblocking configuration fails.
pub fn create_linux_mptcp_stream_fd(is_ipv6: bool) -> io::Result<std::net::TcpStream> {
    let domain = if is_ipv6 { AF_INET6 } else { AF_INET };
    // SAFETY: `socket` creates a fresh MPTCP descriptor with `SOCK_CLOEXEC` atomically.
    let fd_num = unsafe { socket(domain, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_MPTCP) };
    if fd_num < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd_num >= 0` is uniquely owned here.
    let fd = unsafe { OwnedFd::from_raw_fd(fd_num) };
    set_fd_cloexec(fd.as_raw_fd())?;
    set_fd_nonblocking(fd.as_raw_fd(), true)?;
    Ok(std::net::TcpStream::from(fd))
}

fn query_linux_tcp_seq_ack_fd(tcp_fd: RawFd) -> io::Result<(u32, u32)> {
    struct TcpRepairGuard(RawFd);
    impl Drop for TcpRepairGuard {
        fn drop(&mut self) {
            let _ = set_sockopt_int(self.0, SOL_TCP, TCP_REPAIR, 0);
        }
    }

    set_sockopt_int(tcp_fd, SOL_TCP, TCP_REPAIR, 1)?;
    let _guard = TcpRepairGuard(tcp_fd);

    let mut snd_nxt: u32 = 0;
    set_sockopt_int(tcp_fd, SOL_TCP, TCP_REPAIR_QUEUE, TCP_SEND_QUEUE)?;
    let mut len = u32::try_from(size_of::<u32>()).unwrap_or(4);
    // SAFETY: `snd_nxt` is writable for `len` bytes (`size_of::<u32>()`) and `len` is in/out.
    if unsafe {
        getsockopt(
            tcp_fd,
            SOL_TCP,
            TCP_QUEUE_SEQ,
            (&raw mut snd_nxt).cast::<c_void>(),
            &raw mut len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if !usize::try_from(len).is_ok_and(|n| n >= size_of::<u32>()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short TCP_QUEUE_SEQ (send)",
        ));
    }

    let mut rcv_nxt: u32 = 0;
    set_sockopt_int(tcp_fd, SOL_TCP, TCP_REPAIR_QUEUE, TCP_RECV_QUEUE)?;
    len = u32::try_from(size_of::<u32>()).unwrap_or(4);
    // SAFETY: `rcv_nxt` is writable for `len` bytes (`size_of::<u32>()`) and `len` is in/out.
    if unsafe {
        getsockopt(
            tcp_fd,
            SOL_TCP,
            TCP_QUEUE_SEQ,
            (&raw mut rcv_nxt).cast::<c_void>(),
            &raw mut len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if !usize::try_from(len).is_ok_and(|n| n >= size_of::<u32>()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short TCP_QUEUE_SEQ (recv)",
        ));
    }

    Ok((snd_nxt, rcv_nxt))
}

fn open_netns_spec_for_spoof(spec: &str) -> io::Result<OwnedFd> {
    if spec.is_empty() || spec.as_bytes().contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "tlsSpoof netns must be non-empty without NUL bytes",
        ));
    }
    if spec.starts_with('/') {
        return open_netns_file(spec);
    }
    if spec.contains('/') || spec == "." || spec == ".." {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "tlsSpoof netns name must not contain path separators",
        ));
    }
    match open_netns_file(&format!("/run/netns/{spec}")) {
        Ok(fd) => Ok(fd),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            open_netns_file(&format!("/var/run/netns/{spec}"))
        }
        Err(err) => Err(err),
    }
}

fn send_linux_tcp_spoof_raw_packet(
    is_ipv6: bool,
    dst: SocketAddr,
    packet: &[u8],
    routing_mark: u32,
    bind_interface: Option<&str>,
) -> io::Result<()> {
    let domain = if is_ipv6 { AF_INET6 } else { AF_INET };
    // SAFETY: `socket` creates a fresh raw IP socket with `SOCK_CLOEXEC` atomically.
    let raw_num = unsafe { socket(domain, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_RAW) };
    if raw_num < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw_num >= 0` is uniquely owned here.
    let raw_fd = unsafe { OwnedFd::from_raw_fd(raw_num) };
    set_fd_cloexec(raw_fd.as_raw_fd())?;
    if is_ipv6 {
        let _ = set_sockopt_int(raw_fd.as_raw_fd(), SOL_IPV6, IPV6_HDRINCL, 1);
    } else {
        set_sockopt_int(raw_fd.as_raw_fd(), SOL_IP, IP_HDRINCL, 1)?;
    }
    apply_mark_and_bind_iface_fd(raw_fd.as_raw_fd(), routing_mark, bind_interface)?;

    let sent = loop {
        let rc = match dst {
            SocketAddr::V4(v4) => {
                let sa = SockaddrIn {
                    family: u16::try_from(AF_INET).unwrap_or(2),
                    port: v4.port().to_be(),
                    addr: InAddr {
                        s_addr: u32::from_ne_bytes(v4.ip().octets()),
                    },
                    zero: [0; 8],
                };
                // SAFETY: `raw_fd` is live, `packet` is readable for `packet.len()`, and `sa` is initialized.
                unsafe {
                    sendto(
                        raw_fd.as_raw_fd(),
                        packet.as_ptr().cast::<c_void>(),
                        packet.len(),
                        0,
                        (&raw const sa).cast::<c_void>(),
                        u32::try_from(size_of::<SockaddrIn>()).unwrap_or(16),
                    )
                }
            }
            SocketAddr::V6(v6) => {
                // Linux rawv6_sendmsg requires sin6_port == 0 when sending IPPROTO_RAW headers.
                let sa = SockaddrIn6 {
                    family: u16::try_from(AF_INET6).unwrap_or(10),
                    port: 0,
                    flowinfo: 0,
                    addr: In6Addr {
                        s6_addr: v6.ip().octets(),
                    },
                    scope_id: v6.scope_id(),
                };
                // SAFETY: `raw_fd` is live, `packet` is readable for `packet.len()`, and `sa` is initialized.
                unsafe {
                    sendto(
                        raw_fd.as_raw_fd(),
                        packet.as_ptr().cast::<c_void>(),
                        packet.len(),
                        0,
                        (&raw const sa).cast::<c_void>(),
                        u32::try_from(size_of::<SockaddrIn6>()).unwrap_or(28),
                    )
                }
            }
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(EINTR) {
                continue;
            }
            return Err(err);
        }
        break rc;
    };
    if sent.cast_unsigned() != packet.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            format!("short raw tcpSpoof sendto: {sent} of {} bytes", packet.len()),
        ));
    }
    Ok(())
}

/// Injects a TTL-limited / corrupted TCP decoy packet referencing a connected Linux TCP socket.
///
/// Uses `TCP_REPAIR` (`CAP_NET_ADMIN`) to read exact kernel `snd_nxt`/`rcv_nxt`, builds the raw
/// IPv4/IPv6+TCP packet, and transmits via `SOCK_RAW` + `IPPROTO_RAW` (`CAP_NET_RAW`).
/// When `req.netns` is `Some(ns)`, raw socket creation, `SO_BINDTODEVICE`/`SO_MARK`, and `sendto`
/// execute inside the target network namespace via [`run_in_netns_fd`].
/// Unprivileged failures, invalid/missing `netns`, or address mismatches fail closed with `Err`.
///
/// # Errors
/// Returns an error if address families mismatch, `netns` cannot be opened/entered,
/// `TCP_REPAIR`/`SOCK_RAW` lacks privilege, or `sendto` fails.
pub fn inject_linux_tcp_spoof_decoy_fd(
    tcp_fd: RawFd,
    req: &crate::TcpSpoofDecoyRequest<'_>,
) -> io::Result<()> {
    let is_ipv6 = match (req.src, req.dst) {
        (SocketAddr::V4(_), SocketAddr::V4(_)) => false,
        (SocketAddr::V6(_), SocketAddr::V6(_)) => true,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tlsSpoof source and destination address families must match",
            ));
        }
    };
    let netns_fd = req.netns.map(open_netns_spec_for_spoof).transpose()?;
    let (seq_num, ack_num) = query_linux_tcp_seq_ack_fd(tcp_fd)?;
    let packet = crate::build_tcp_spoof_packet(
        req.src,
        req.dst,
        seq_num,
        ack_num,
        req.ttl,
        req.corrupt,
        req.payload,
    )?;

    if let Some(ns_fd) = netns_fd {
        let dst = req.dst;
        let routing_mark = req.routing_mark;
        let bind_interface = req.bind_interface.map(str::to_owned);
        run_in_netns_fd(ns_fd.as_fd(), move || {
            send_linux_tcp_spoof_raw_packet(
                is_ipv6,
                dst,
                &packet,
                routing_mark,
                bind_interface.as_deref(),
            )
        })
    } else {
        send_linux_tcp_spoof_raw_packet(
            is_ipv6,
            req.dst,
            &packet,
            req.routing_mark,
            req.bind_interface,
        )
    }
}

const TCP_ULP: c_int = 31;
const SOL_TLS: c_int = 282;
const TLS_TX: c_int = 1;
const TLS_RX: c_int = 2;
const TLS_SET_RECORD_TYPE: c_int = 1;
const TLS_GET_RECORD_TYPE: c_int = 2;
const MSG_NOSIGNAL: c_int = 0x4000;

pub const TLS_1_2_VERSION: u16 = 0x0303;
pub const TLS_1_3_VERSION: u16 = 0x0304;

const TLS_CIPHER_AES_GCM_128: u16 = 51;
const TLS_CIPHER_AES_GCM_256: u16 = 52;
const TLS_CIPHER_CHACHA20_POLY1305: u16 = 54;

#[repr(C)]
struct UtsName {
    sysname: [c_char; 65],
    nodename: [c_char; 65],
    release: [c_char; 65],
    version: [c_char; 65],
    machine: [c_char; 65],
    domainname: [c_char; 65],
}

unsafe extern "C" {
    fn uname(buf: *mut UtsName) -> c_int;
}

fn parse_kernel_major_minor(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.trim().split('.');
    let major_str = parts.next()?;
    let minor_raw = parts.next()?;
    let minor_digits: String = minor_raw
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    if minor_digits.is_empty() {
        return None;
    }
    let major = major_str.parse::<u32>().ok()?;
    let minor = minor_digits.parse::<u32>().ok()?;
    Some((major, minor))
}

/// Returns the running Linux kernel `(major, minor)` version, cached process-wide.
///
/// # Errors
/// Returns an error if both `/proc/sys/kernel/osrelease` and `uname` fail or cannot be parsed.
pub fn linux_kernel_major_minor() -> io::Result<(u32, u32)> {
    static KERNEL_VERSION: std::sync::OnceLock<(u32, u32)> = std::sync::OnceLock::new();
    if let Some(&cached) = KERNEL_VERSION.get() {
        return Ok(cached);
    }
    if let Ok(osrelease) = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        && let Some(parsed) = parse_kernel_major_minor(&osrelease)
    {
        let _ = KERNEL_VERSION.set(parsed);
        return Ok(parsed);
    }
    let mut uts = UtsName {
        sysname: [0; 65],
        nodename: [0; 65],
        release: [0; 65],
        version: [0; 65],
        machine: [0; 65],
        domainname: [0; 65],
    };
    // SAFETY: `uts` is a writable `UtsName` matching the Linux `struct utsname` ABI.
    let rc = unsafe { uname(&raw mut uts) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let rel_bytes: Vec<u8> = uts
        .release
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c.to_ne_bytes()[0])
        .collect();
    let rel = std::str::from_utf8(&rel_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 uname release"))?;
    let parsed = parse_kernel_major_minor(rel)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unparseable kernel release"))?;
    let _ = KERNEL_VERSION.set(parsed);
    Ok(parsed)
}

/// Attaches the Linux `"tls"` TCP ULP (`TCP_ULP = 31`) before key programming or extraction.
///
/// # Errors
/// Returns an OS I/O error if `setsockopt(SOL_TCP, TCP_ULP, "tls")` fails.
pub fn enable_tcp_ulp_tls(fd: BorrowedFd<'_>) -> io::Result<()> {
    const ULP_NAME: &[u8; 4] = b"tls\0";
    // SAFETY: `fd` is borrowed live and `ULP_NAME` is a static 4-byte NUL-terminated buffer.
    let rc = unsafe {
        setsockopt(
            fd.as_raw_fd(),
            SOL_TCP,
            TCP_ULP,
            ULP_NAME.as_ptr().cast::<c_void>(),
            4,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn zeroize_volatile(bytes: &mut [u8]) {
    for b in bytes {
        // SAFETY: `b` is a valid unique mutable reference to a `u8` inside `bytes`.
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Kernel TLS crypto material for one direction (`TLS_TX` or `TLS_RX`), zeroized on drop.
pub enum KtlsCipherInfo {
    Aes128Gcm {
        version: u16,
        key: [u8; 16],
        salt: [u8; 4],
        iv: [u8; 8],
        rec_seq: [u8; 8],
    },
    Aes256Gcm {
        version: u16,
        key: [u8; 32],
        salt: [u8; 4],
        iv: [u8; 8],
        rec_seq: [u8; 8],
    },
    Chacha20Poly1305 {
        version: u16,
        key: [u8; 32],
        iv: [u8; 12],
        rec_seq: [u8; 8],
    },
}

impl Drop for KtlsCipherInfo {
    fn drop(&mut self) {
        match self {
            Self::Aes128Gcm {
                key,
                salt,
                iv,
                rec_seq,
                ..
            } => {
                zeroize_volatile(key);
                zeroize_volatile(salt);
                zeroize_volatile(iv);
                zeroize_volatile(rec_seq);
            }
            Self::Aes256Gcm {
                key,
                salt,
                iv,
                rec_seq,
                ..
            } => {
                zeroize_volatile(key);
                zeroize_volatile(salt);
                zeroize_volatile(iv);
                zeroize_volatile(rec_seq);
            }
            Self::Chacha20Poly1305 {
                key,
                iv,
                rec_seq,
                ..
            } => {
                zeroize_volatile(key);
                zeroize_volatile(iv);
                zeroize_volatile(rec_seq);
            }
        }
    }
}

#[repr(C)]
struct TlsCryptoInfo {
    version: u16,
    cipher_type: u16,
}

#[repr(C)]
struct Tls12CryptoInfoAesGcm128 {
    info: TlsCryptoInfo,
    iv: [u8; 8],
    key: [u8; 16],
    salt: [u8; 4],
    rec_seq: [u8; 8],
}

#[repr(C)]
struct Tls12CryptoInfoAesGcm256 {
    info: TlsCryptoInfo,
    iv: [u8; 8],
    key: [u8; 32],
    salt: [u8; 4],
    rec_seq: [u8; 8],
}

#[repr(C)]
struct Tls12CryptoInfoChacha20Poly1305 {
    info: TlsCryptoInfo,
    iv: [u8; 12],
    key: [u8; 32],
    salt: [u8; 0],
    rec_seq: [u8; 8],
}

fn set_tls_sockopt<T>(fd: BorrowedFd<'_>, optname: c_int, raw: &T) -> c_int {
    let len = u32::try_from(size_of::<T>()).unwrap_or(0);
    // SAFETY: `fd` is borrowed live and `raw` is a fully initialized `#[repr(C)]` kTLS ABI struct.
    unsafe { setsockopt(fd.as_raw_fd(), SOL_TLS, optname, std::ptr::from_ref(raw).cast::<c_void>(), len) }
}

/// Programs `SOL_TLS` `TLS_TX` or `TLS_RX` crypto state after `TCP_ULP` attachment.
///
/// # Errors
/// Returns an OS I/O error if `setsockopt(SOL_TLS, ...)` fails.
pub fn set_ktls_crypto_info(fd: BorrowedFd<'_>, tx: bool, info: &KtlsCipherInfo) -> io::Result<()> {
    let optname = if tx { TLS_TX } else { TLS_RX };
    let rc = match info {
        KtlsCipherInfo::Aes128Gcm {
            version,
            key,
            salt,
            iv,
            rec_seq,
        } => {
            let mut raw = Tls12CryptoInfoAesGcm128 {
                info: TlsCryptoInfo {
                    version: *version,
                    cipher_type: TLS_CIPHER_AES_GCM_128,
                },
                iv: *iv,
                key: *key,
                salt: *salt,
                rec_seq: *rec_seq,
            };
            let rc = set_tls_sockopt(fd, optname, &raw);
            zeroize_volatile(&mut raw.iv);
            zeroize_volatile(&mut raw.key);
            zeroize_volatile(&mut raw.salt);
            zeroize_volatile(&mut raw.rec_seq);
            rc
        }
        KtlsCipherInfo::Aes256Gcm {
            version,
            key,
            salt,
            iv,
            rec_seq,
        } => {
            let mut raw = Tls12CryptoInfoAesGcm256 {
                info: TlsCryptoInfo {
                    version: *version,
                    cipher_type: TLS_CIPHER_AES_GCM_256,
                },
                iv: *iv,
                key: *key,
                salt: *salt,
                rec_seq: *rec_seq,
            };
            let rc = set_tls_sockopt(fd, optname, &raw);
            zeroize_volatile(&mut raw.iv);
            zeroize_volatile(&mut raw.key);
            zeroize_volatile(&mut raw.salt);
            zeroize_volatile(&mut raw.rec_seq);
            rc
        }
        KtlsCipherInfo::Chacha20Poly1305 {
            version,
            key,
            iv,
            rec_seq,
        } => {
            let mut raw = Tls12CryptoInfoChacha20Poly1305 {
                info: TlsCryptoInfo {
                    version: *version,
                    cipher_type: TLS_CIPHER_CHACHA20_POLY1305,
                },
                iv: *iv,
                key: *key,
                salt: [],
                rec_seq: *rec_seq,
            };
            let rc = set_tls_sockopt(fd, optname, &raw);
            zeroize_volatile(&mut raw.iv);
            zeroize_volatile(&mut raw.key);
            zeroize_volatile(&mut raw.rec_seq);
            rc
        }
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[repr(C, align(8))]
struct KtlsAlignedCmsg([u8; 64]);

/// Reads a single decrypted kTLS record via `recvmsg` and extracts `TLS_GET_RECORD_TYPE` cmsg.
///
/// # Errors
/// Returns an OS I/O error if `recvmsg` fails.
pub fn ktls_recv_record(fd: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<(usize, Option<u8>)> {
    if buf.is_empty() {
        return Ok((0, None));
    }
    let mut iov = IoVec {
        iov_base: buf.as_mut_ptr().cast::<c_void>(),
        iov_len: buf.len(),
    };
    let mut cmsg_buf = KtlsAlignedCmsg([0; 64]);
    let mut msg = MsgHdr {
        name: std::ptr::null_mut(),
        namelen: 0,
        iov: &raw mut iov,
        iovlen: 1,
        control: cmsg_buf.0.as_mut_ptr().cast::<c_void>(),
        controllen: cmsg_buf.0.len(),
        flags: 0,
    };
    let n = loop {
        // SAFETY: `fd` is borrowed live and `msg` points to live stack/caller buffers.
        let rc = unsafe { recvmsg(fd.as_raw_fd(), &raw mut msg, 0) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(EINTR) {
                continue;
            }
            return Err(err);
        }
        break rc;
    };
    let read_len = n.cast_unsigned();
    if read_len == 0 {
        return Ok((0, None));
    }
    let hdr_size = size_of::<CmsgHdr>();
    let hdr_aligned = cmsg_align(hdr_size);
    let total = msg.controllen.min(cmsg_buf.0.len());
    let base = cmsg_buf.0.as_ptr();
    let mut offset = 0_usize;
    let mut record_type = None;
    while offset.checked_add(hdr_size).is_some_and(|end| end <= total) {
        // SAFETY: `offset + hdr_size <= total <= cmsg_buf.0.len()`.
        let hdr = unsafe { std::ptr::read_unaligned(base.add(offset).cast::<CmsgHdr>()) };
        if hdr.len < hdr_size || offset.checked_add(hdr.len).is_none_or(|end| end > total) {
            break;
        }
        let payload_len = hdr.len.saturating_sub(hdr_aligned);
        if hdr.level == SOL_TLS
            && hdr.ty == TLS_GET_RECORD_TYPE
            && payload_len >= 1
            && let Some(pos) = offset.checked_add(hdr_aligned)
            && pos < total
        {
            record_type = cmsg_buf.0.get(pos).copied();
            break;
        }
        let Some(next) = offset.checked_add(cmsg_align(hdr.len).max(hdr_size)) else {
            break;
        };
        offset = next;
    }
    Ok((read_len, record_type))
}

/// Sends a single TLS control or application record via `sendmsg` with `TLS_SET_RECORD_TYPE` cmsg.
///
/// # Errors
/// Returns an OS I/O error if `sendmsg` fails.
pub fn ktls_send_record(fd: BorrowedFd<'_>, record_type: u8, payload: &[u8]) -> io::Result<usize> {
    const {
        assert!(cmsg_align(size_of::<CmsgHdr>()) + cmsg_align(1) <= 64);
    }
    if payload.is_empty() {
        return Ok(0);
    }
    let mut iov = IoVec {
        iov_base: payload.as_ptr().cast_mut().cast::<c_void>(),
        iov_len: payload.len(),
    };
    let hdr_size = size_of::<CmsgHdr>();
    let hdr_aligned = cmsg_align(hdr_size);
    let cmsg_len = hdr_aligned + 1;
    let ctrl_len = hdr_aligned + cmsg_align(1);
    let mut cmsg_buf = KtlsAlignedCmsg([0; 64]);
    let hdr = CmsgHdr {
        len: cmsg_len,
        level: SOL_TLS,
        ty: TLS_SET_RECORD_TYPE,
    };
    // SAFETY: `hdr_size <= hdr_aligned < 64` (checked by compile-time assertion above), and
    // `hdr` and `cmsg_buf.0` are disjoint stack allocations.
    unsafe {
        std::ptr::copy_nonoverlapping(
            (&raw const hdr).cast::<u8>(),
            cmsg_buf.0.as_mut_ptr(),
            hdr_size,
        );
    }
    cmsg_buf.0[hdr_aligned] = record_type;
    let msg = MsgHdr {
        name: std::ptr::null_mut(),
        namelen: 0,
        iov: &raw mut iov,
        iovlen: 1,
        control: cmsg_buf.0.as_mut_ptr().cast::<c_void>(),
        controllen: ctrl_len,
        flags: 0,
    };
    let n = loop {
        // SAFETY: `fd` is borrowed live and `msg` points to live payload & control buffers.
        let rc = unsafe { sendmsg(fd.as_raw_fd(), &raw const msg, MSG_NOSIGNAL) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(EINTR) {
                continue;
            }
            return Err(err);
        }
        break rc;
    };
    Ok(n.cast_unsigned())
}

/// Probes whether the Linux `tcp_brutal` congestion control module is loaded and selectable.
///
/// # Errors
/// Returns an OS I/O error if creating the probe socket or setting `TCP_CONGESTION="brutal"` fails.
pub fn probe_tcp_brutal_available() -> io::Result<()> {
    // SAFETY: `socket` creates a fresh TCP descriptor with `SOCK_CLOEXEC` atomically.
    let fd_num = unsafe { socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0) };
    if fd_num < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd_num >= 0` is uniquely owned here.
    let fd = unsafe { OwnedFd::from_raw_fd(fd_num) };
    set_fd_cloexec(fd.as_raw_fd())?;
    let cc = b"brutal";
    let len = u32::try_from(cc.len()).unwrap_or(6);
    // SAFETY: `fd` is open and `cc` is readable for `len` bytes.
    let rc = unsafe {
        setsockopt(
            fd.as_raw_fd(),
            SOL_TCP,
            TCP_CONGESTION,
            cc.as_ptr().cast::<c_void>(),
            len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Switches a connected Linux TCP socket to `brutal` congestion control and programs its
/// packed 12-byte `brutal_params` (`rate: u64` B/s clamped `>= 65_536`, `cwnd_gain: u32 = 20`).
///
/// # Errors
/// Returns an OS I/O error if setting `TCP_CONGESTION` or `TCP_BRUTAL_PARAMS` fails.
pub fn set_tcp_brutal_rate_fd(fd: RawFd, send_bps: u64) -> io::Result<()> {
    let cc = b"brutal";
    let cc_len = u32::try_from(cc.len()).unwrap_or(6);
    // SAFETY: `cc` is readable for `cc_len` bytes.
    let rc_cc = unsafe {
        setsockopt(
            fd,
            SOL_TCP,
            TCP_CONGESTION,
            cc.as_ptr().cast::<c_void>(),
            cc_len,
        )
    };
    if rc_cc != 0 {
        return Err(io::Error::last_os_error());
    }
    let params = crate::encode_tcp_brutal_params(send_bps);
    let params_len = u32::try_from(params.len()).unwrap_or(12);
    // SAFETY: `params` is a 12-byte packed `brutal_params` buffer readable for `params_len` bytes.
    let rc_params = unsafe {
        setsockopt(
            fd,
            SOL_TCP,
            TCP_BRUTAL_PARAMS,
            params.as_ptr().cast::<c_void>(),
            params_len,
        )
    };
    if rc_params != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod holder_tests {
    use std::os::fd::AsFd as _;

    use super::{
        create_unshared_netns, enter_unprivileged_userns_main_thread, is_holder_alive_in_netns,
        spawn_netns_holder_process,
    };

    #[test]
    fn holder_process_survives_scoped_thread_exit_and_reaps_cleanly() {
        let _ = enter_unprivileged_userns_main_thread();
        let Ok(netns) = create_unshared_netns(true) else {
            return;
        };
        let holder = spawn_netns_holder_process(netns.as_fd())
            .expect("spawn_netns_holder_process should succeed");
        let pid = holder.pid();
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(
            is_holder_alive_in_netns(pid, netns.as_fd()),
            "holder process must survive scoped helper thread exit"
        );
        drop(holder);
        assert!(
            !is_holder_alive_in_netns(pid, netns.as_fd()),
            "holder process must terminate cleanly on drop"
        );
    }

    #[test]
    fn tcp_spoof_decoy_rejects_invalid_and_missing_netns_fail_closed() {
        let req_empty = crate::TcpSpoofDecoyRequest {
            src: "127.0.0.1:40000".parse().expect("src"),
            dst: "127.0.0.1:443".parse().expect("dst"),
            seq_num: 1,
            ack_num: 1,
            ttl: 4,
            corrupt: crate::TcpSpoofCorruptKind::WrongSequence,
            payload: b"decoy",
            bind_interface: Some("eth0"),
            routing_mark: 0,
            routing_table: None,
            netns: Some(""),
        };
        let err_empty = super::inject_linux_tcp_spoof_decoy_fd(-1, &req_empty)
            .expect_err("empty netns must fail closed");
        assert_eq!(err_empty.kind(), std::io::ErrorKind::InvalidInput);

        let req_traversal = crate::TcpSpoofDecoyRequest {
            netns: Some("../escape"),
            ..req_empty
        };
        let err_traversal = super::inject_linux_tcp_spoof_decoy_fd(-1, &req_traversal)
            .expect_err("relative path traversal netns must fail closed");
        assert_eq!(err_traversal.kind(), std::io::ErrorKind::InvalidInput);

        let req_missing = crate::TcpSpoofDecoyRequest {
            netns: Some("/nonexistent/weneed_tls_spoof_netns_probe"),
            ..req_empty
        };
        let err_missing = super::inject_linux_tcp_spoof_decoy_fd(-1, &req_missing)
            .expect_err("missing netns path must fail closed");
        assert_eq!(err_missing.kind(), std::io::ErrorKind::NotFound);
    }
}
