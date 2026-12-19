// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Unix `AF_UNIX` `SCM_RIGHTS` file-descriptor protection client (`protectPath`).
//!
//! Used on Android, Linux, Darwin, and FreeBSD when an unprivileged Core asks
//! a host VPN service (e.g. Android `VpnService.protect`) to exempt an outbound
//! socket before connecting.

use std::ffi::{CString, c_char, c_int, c_void};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

const AF_UNIX: c_int = 1;
const SOCK_STREAM: c_int = 1;
const SCM_RIGHTS: c_int = 1;

#[cfg(any(target_os = "linux", target_os = "android"))]
const SOCK_CLOEXEC: c_int = 0o2_000_000;
#[cfg(target_os = "freebsd")]
const SOCK_CLOEXEC: c_int = 0x1000_0000;
#[cfg(any(target_os = "macos", target_os = "ios"))]
const F_GETFD: c_int = 1;
#[cfg(any(target_os = "macos", target_os = "ios"))]
const F_SETFD: c_int = 2;
#[cfg(any(target_os = "macos", target_os = "ios"))]
const FD_CLOEXEC: c_int = 1;

#[cfg(any(target_os = "linux", target_os = "android"))]
const SOL_SOCKET: c_int = 1;

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
const SOL_SOCKET: c_int = 0xffff;

#[cfg(any(target_os = "macos", target_os = "ios"))]
const SO_NOSIGPIPE: c_int = 0x1022;

#[cfg(any(target_os = "linux", target_os = "android"))]
const MSG_NOSIGNAL: c_int = 0x4000;
#[cfg(target_os = "freebsd")]
const MSG_NOSIGNAL: c_int = 0x20000;
#[cfg(any(target_os = "macos", target_os = "ios"))]
const MSG_NOSIGNAL: c_int = 0;

#[cfg(any(target_os = "linux", target_os = "android"))]
#[repr(C)]
struct SockaddrUn {
    sun_family: u16,
    sun_path: [c_char; 108],
}

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
#[repr(C)]
#[allow(
    clippy::struct_field_names,
    reason = "POSIX sockaddr_un ABI field names"
)]
struct SockaddrUn {
    sun_len: u8,
    sun_family: u8,
    sun_path: [c_char; 104],
}

#[repr(C)]
struct IoVec {
    iov_base: *mut c_void,
    iov_len: usize,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[repr(C)]
#[allow(
    clippy::struct_field_names,
    reason = "POSIX msghdr ABI field names"
)]
struct MsgHdr {
    msg_name: *mut c_void,
    msg_namelen: u32,
    msg_iov: *mut IoVec,
    msg_iovlen: usize,
    msg_control: *mut c_void,
    msg_controllen: usize,
    msg_flags: c_int,
}

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
#[repr(C)]
#[allow(
    clippy::struct_field_names,
    reason = "POSIX msghdr ABI field names"
)]
struct MsgHdr {
    msg_name: *mut c_void,
    msg_namelen: u32,
    msg_iov: *mut IoVec,
    msg_iovlen: c_int,
    msg_control: *mut c_void,
    msg_controllen: u32,
    msg_flags: c_int,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[repr(C)]
#[allow(
    clippy::struct_field_names,
    reason = "POSIX cmsghdr ABI field names"
)]
struct CmsgHdr {
    cmsg_len: usize,
    cmsg_level: c_int,
    cmsg_type: c_int,
}

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
#[repr(C)]
#[allow(
    clippy::struct_field_names,
    reason = "POSIX cmsghdr ABI field names"
)]
struct CmsgHdr {
    cmsg_len: u32,
    cmsg_level: c_int,
    cmsg_type: c_int,
}

unsafe extern "C" {
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn connect(sockfd: c_int, addr: *const c_void, addrlen: u32) -> c_int;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    fn setsockopt(
        sockfd: c_int,
        level: c_int,
        optname: c_int,
        optval: *const c_void,
        optlen: u32,
    ) -> c_int;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn sendmsg(sockfd: c_int, msg: *const MsgHdr, flags: c_int) -> isize;
    fn recv(sockfd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
    #[cfg(test)]
    fn recvmsg(sockfd: c_int, msg: *mut MsgHdr, flags: c_int) -> isize;
}

const fn cmsg_align_size() -> usize {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        4
    }
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    {
        std::mem::size_of::<usize>()
    }
}

const fn cmsg_align(len: usize) -> usize {
    let align = cmsg_align_size();
    (len + align - 1) & !(align - 1)
}

fn build_unix_addr(socket_path: &str) -> io::Result<(SockaddrUn, u32)> {
    let cname = CString::new(socket_path).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "protectPath contains interior NUL byte",
        )
    })?;
    let bytes = cname.as_bytes_with_nul();
    if bytes.len() <= 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "protectPath cannot be empty",
        ));
    }

    let mut addr = SockaddrUn {
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
        sun_len: 0,
        #[cfg(any(target_os = "linux", target_os = "android"))]
        sun_family: u16::try_from(AF_UNIX).unwrap_or(1),
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
        sun_family: u8::try_from(AF_UNIX).unwrap_or(1),
        #[cfg(any(target_os = "linux", target_os = "android"))]
        sun_path: [0; 108],
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
        sun_path: [0; 104],
    };
    if bytes.len() > addr.sun_path.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "protectPath exceeds sockaddr_un.sun_path limit",
        ));
    }
    for (dst, &b) in addr.sun_path.iter_mut().zip(bytes.iter()) {
        *dst = c_char::from_ne_bytes([b]);
    }
    let addr_len = u32::try_from(std::mem::size_of::<SockaddrUn>())
        .map_err(|_| io::Error::other("sockaddr_un size overflow"))?;
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    {
        addr.sun_len = u8::try_from(addr_len)
            .map_err(|_| io::Error::other("sockaddr_un sun_len overflow"))?;
    }
    Ok((addr, addr_len))
}

fn open_configured_unix_socket() -> io::Result<OwnedFd> {
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "freebsd"))]
    let sock_type = SOCK_STREAM | SOCK_CLOEXEC;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let sock_type = SOCK_STREAM;

    // SAFETY: Standard POSIX `socket(AF_UNIX, SOCK_STREAM, 0)` call with no pointers.
    let raw_sock = unsafe { socket(AF_UNIX, sock_type, 0) };
    if raw_sock < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw_sock >= 0` is a freshly created, uniquely owned file descriptor.
    let sock = unsafe { OwnedFd::from_raw_fd(raw_sock) };

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        // SAFETY: `sock` is a valid open descriptor; `F_GETFD`/`F_SETFD` take no pointers.
        let current = unsafe { fcntl(sock.as_raw_fd(), F_GETFD, 0) };
        if current < 0 {
            return Err(io::Error::last_os_error());
        }
        if (current & FD_CLOEXEC) == 0 {
            // SAFETY: `sock` is a valid open descriptor.
            if unsafe { fcntl(sock.as_raw_fd(), F_SETFD, current | FD_CLOEXEC) } < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        let on: c_int = 1;
        let on_len = u32::try_from(std::mem::size_of::<c_int>()).unwrap_or(4);
        // SAFETY: `sock` is open and `&raw const on` points to a live `c_int`.
        let _ = unsafe {
            setsockopt(
                sock.as_raw_fd(),
                SOL_SOCKET,
                SO_NOSIGPIPE,
                (&raw const on).cast::<c_void>(),
                on_len,
            )
        };
    }

    // Delegate SO_SNDTIMEO/SO_RCVTIMEO to Rust stdlib so 32-bit time64 targets
    // (Linux musl 1.2+, FreeBSD non-x86) always use the exact target `timeval` ABI.
    let stream = std::os::unix::net::UnixStream::from(sock);
    let timeout = Some(std::time::Duration::from_secs(3));
    stream.set_write_timeout(timeout)?;
    stream.set_read_timeout(timeout)?;
    Ok(OwnedFd::from(stream))
}

fn send_scm_rights_and_read_ack(sock: &OwnedFd, target_fd: RawFd) -> io::Result<()> {
    const DATA_OFFSET: usize = cmsg_align(std::mem::size_of::<CmsgHdr>());
    const TOTAL_CMSG_LEN: usize = DATA_OFFSET + std::mem::size_of::<RawFd>();
    const PADDED_CMSG_LEN: usize = cmsg_align(TOTAL_CMSG_LEN);
    const CMSG_BUF_BYTES: usize = 8 * std::mem::size_of::<u64>();
    const {
        assert!(PADDED_CMSG_LEN <= CMSG_BUF_BYTES);
    }

    let mut payload = [0_u8; 1];
    let mut iov = IoVec {
        iov_base: payload.as_mut_ptr().cast::<c_void>(),
        iov_len: payload.len(),
    };
    let fd_bytes = target_fd.to_ne_bytes();
    let mut cmsg_buf = [0_u64; 8];
    let cmsg_ptr = cmsg_buf.as_mut_ptr().cast::<u8>();
    let hdr = CmsgHdr {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        cmsg_len: TOTAL_CMSG_LEN,
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
        cmsg_len: u32::try_from(TOTAL_CMSG_LEN)
            .map_err(|_| io::Error::other("cmsg_len overflow"))?,
        cmsg_level: SOL_SOCKET,
        cmsg_type: SCM_RIGHTS,
    };
    // SAFETY: Compile-time assert above guarantees `PADDED_CMSG_LEN <= 64` (`cmsg_buf` byte size),
    // so writing `CmsgHdr` at offset 0 and `fd_bytes` at `DATA_OFFSET` stays strictly within `cmsg_buf`.
    unsafe {
        std::ptr::write_unaligned(cmsg_ptr.cast::<CmsgHdr>(), hdr);
        std::ptr::copy_nonoverlapping(fd_bytes.as_ptr(), cmsg_ptr.add(DATA_OFFSET), fd_bytes.len());
    }

    let msg = MsgHdr {
        msg_name: std::ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: &raw mut iov,
        msg_iovlen: 1,
        msg_control: cmsg_buf.as_mut_ptr().cast::<c_void>(),
        #[cfg(any(target_os = "linux", target_os = "android"))]
        msg_controllen: PADDED_CMSG_LEN,
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
        msg_controllen: u32::try_from(PADDED_CMSG_LEN)
            .map_err(|_| io::Error::other("msg_controllen overflow"))?,
        msg_flags: 0,
    };
    let sent = loop {
        // SAFETY: `sock` is open; `msg`, `iov`, `payload`, and `cmsg_buf` remain live for the call.
        let n = unsafe { sendmsg(sock.as_raw_fd(), &raw const msg, MSG_NOSIGNAL) };
        if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        break n;
    };
    if sent != 1 {
        return Err(if sent < 0 {
            io::Error::last_os_error()
        } else {
            io::Error::new(io::ErrorKind::WriteZero, "short SCM_RIGHTS sendmsg")
        });
    }

    let mut ack = [0_u8; 1];
    let recvd = loop {
        // SAFETY: `sock` is open and `ack` has 1 writable byte.
        let n = unsafe { recv(sock.as_raw_fd(), ack.as_mut_ptr().cast::<c_void>(), 1, 0) };
        if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        break n;
    };
    if recvd < 0 {
        return Err(io::Error::last_os_error());
    }
    if recvd == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "protectPath helper closed without ack",
        ));
    }
    if ack[0] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("protectPath helper rejected socket protection (code {})", ack[0]),
        ));
    }
    Ok(())
}

/// Validates and passes `target_fd` via `AF_UNIX` `SCM_RIGHTS` to `socket_path`
/// using a 3-second send/receive timeout and expects a 1-byte zero acknowledgment.
///
/// # Errors
/// Returns `InvalidInput` for negative fd or invalid path, OS socket/connect/timeout errors,
/// `UnexpectedEof` if the helper closes without ack, or `PermissionDenied` on non-zero ack.
pub fn protect_fd_via_unix_socket(socket_path: &str, target_fd: RawFd) -> io::Result<()> {
    if target_fd < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot protect negative file descriptor",
        ));
    }
    let (addr, addr_len) = build_unix_addr(socket_path)?;
    let sock = open_configured_unix_socket()?;

    loop {
        // SAFETY: `sock` is open and `&raw const addr` points to an initialized `SockaddrUn`
        // of exact size `addr_len`.
        let rc = unsafe {
            connect(
                sock.as_raw_fd(),
                (&raw const addr).cast::<c_void>(),
                addr_len,
            )
        };
        if rc == 0 {
            break;
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }

    send_scm_rights_and_read_ack(&sock, target_fd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::net::UnixListener;

    #[test]
    fn protect_fd_rejects_empty_and_overlong_paths() {
        assert_eq!(
            protect_fd_via_unix_socket("", 0).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            protect_fd_via_unix_socket("/tmp/ok", -1).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let overlong = format!("/{}", "a".repeat(200));
        assert_eq!(
            protect_fd_via_unix_socket(&overlong, 0).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn protect_fd_passes_fd_over_unix_scm_rights_and_checks_ack() {
        use std::os::unix::fs::DirBuilderExt;

        let name = format!("wp-{}", std::process::id());
        let mut dir = std::env::temp_dir().join(&name);
        if dir.join("p.sock").as_os_str().len() >= 104 {
            dir = std::path::Path::new("/tmp").join(name);
        }
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let sock_path = dir.join("p.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let srv = std::thread::spawn(move || {
            for idx in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut byte = [0_u8; 1];
                let mut iov = IoVec {
                    iov_base: byte.as_mut_ptr().cast::<c_void>(),
                    iov_len: 1,
                };
                let mut cbuf = [0_u64; 8];
                let mut msg = MsgHdr {
                    msg_name: std::ptr::null_mut(),
                    msg_namelen: 0,
                    msg_iov: &raw mut iov,
                    msg_iovlen: 1,
                    msg_control: cbuf.as_mut_ptr().cast::<c_void>(),
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    msg_controllen: std::mem::size_of_val(&cbuf),
                    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
                    msg_controllen: u32::try_from(std::mem::size_of_val(&cbuf))
                        .expect("test control buffer fits in u32"),
                    msg_flags: 0,
                };
                // SAFETY: `stream` is live and `msg` points to valid `iov` and `cbuf` storage.
                let n = unsafe { recvmsg(stream.as_raw_fd(), &raw mut msg, 0) };
                assert_eq!(n, 1);
                let data_off = cmsg_align(std::mem::size_of::<CmsgHdr>());
                let raw_ptr = cbuf.as_ptr().cast::<u8>();
                // SAFETY: `cbuf` is 64 bytes and initialized by `recvmsg` for at least one `CmsgHdr`.
                let hdr = unsafe { std::ptr::read_unaligned(raw_ptr.cast::<CmsgHdr>()) };
                assert_eq!(hdr.cmsg_level, SOL_SOCKET);
                assert_eq!(hdr.cmsg_type, SCM_RIGHTS);
                let mut fd_bytes = [0_u8; 4];
                // SAFETY: `cbuf` has room for `data_off + 4` bytes and does not alias `fd_bytes`.
                unsafe {
                    std::ptr::copy_nonoverlapping(raw_ptr.add(data_off), fd_bytes.as_mut_ptr(), 4);
                }
                let got_fd = RawFd::from_ne_bytes(fd_bytes);
                // SAFETY: `got_fd` is a freshly received `SCM_RIGHTS` descriptor owned by this test.
                let _owned = unsafe { OwnedFd::from_raw_fd(got_fd) };
                let ack = if idx == 0 { [0_u8] } else { [1_u8] };
                stream.write_all(&ack).unwrap();
            }
        });

        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let path_str = sock_path.to_str().unwrap();
        protect_fd_via_unix_socket(path_str, udp.as_raw_fd()).unwrap();
        let err = protect_fd_via_unix_socket(path_str, udp.as_raw_fd()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        srv.join().unwrap();
        std::fs::remove_file(&sock_path).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }
}
