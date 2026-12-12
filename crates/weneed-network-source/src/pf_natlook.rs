// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! FreeBSD and macOS `/dev/pf` `DIOCNATLOOK` state-table codecs and query helpers
//! for `protocol: "redirect"` TCP listeners.
//!
//! Layout verification:
//! - FreeBSD (`sys/netpfil/pf/pf.c` / `net/pfvar.h`): `sizeof(struct pfioc_natlook) == 76`,
//!   `DIOCNATLOOK == _IOWR('D', 23, struct pfioc_natlook) == 0xc04c_4417`,
//!   `AF_INET == 2`, `AF_INET6 == 28`.
//! - macOS / Darwin (`xnu/bsd/net/pfvar.h`): `sizeof(struct pfioc_natlook) == 84`
//!   (`union pf_state_xport` 4-byte port slots), `DIOCNATLOOK == 0xc054_4417`,
//!   `AF_INET == 2`, `AF_INET6 == 30`.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

pub const PF_IN: u8 = 1;
pub const PF_OUT: u8 = 2;
pub const PF_IPPROTO_TCP: u8 = 6;

pub const FREEBSD_AF_INET: u8 = 2;
pub const FREEBSD_AF_INET6: u8 = 28;
pub const FREEBSD_DIOCNATLOOK: u64 = 0xc04c_4417;

pub const DARWIN_AF_INET: u8 = 2;
pub const DARWIN_AF_INET6: u8 = 30;
pub const DARWIN_DIOCNATLOOK: u64 = 0xc054_4417;

/// FreeBSD `struct pfioc_natlook` (76 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(
    clippy::pub_underscore_fields,
    reason = "explicit trailing padding byte matches FreeBSD struct pfioc_natlook ABI"
)]
pub struct FreeBsdPfiocNatlook {
    pub saddr: [u8; 16],
    pub daddr: [u8; 16],
    pub rsaddr: [u8; 16],
    pub rdaddr: [u8; 16],
    pub sport: [u8; 2],
    pub dport: [u8; 2],
    pub rsport: [u8; 2],
    pub rdport: [u8; 2],
    pub af: u8,
    pub proto: u8,
    pub direction: u8,
    pub _pad: u8,
}

/// macOS / Darwin `struct pfioc_natlook` (84 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(
    clippy::pub_underscore_fields,
    reason = "explicit trailing padding byte matches Darwin struct pfioc_natlook ABI"
)]
pub struct DarwinPfiocNatlook {
    pub saddr: [u8; 16],
    pub daddr: [u8; 16],
    pub rsaddr: [u8; 16],
    pub rdaddr: [u8; 16],
    pub sxport: [u8; 4],
    pub dxport: [u8; 4],
    pub rsxport: [u8; 4],
    pub rdxport: [u8; 4],
    pub af: u8,
    pub proto: u8,
    pub direction: u8,
    pub _pad: u8,
}

fn canonicalize_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

fn encode_ip_slot(ip: IpAddr) -> [u8; 16] {
    let mut out = [0u8; 16];
    match ip.to_canonical() {
        IpAddr::V4(v4) => out[..4].copy_from_slice(&v4.octets()),
        IpAddr::V6(v6) => out.copy_from_slice(&v6.octets()),
    }
    out
}

fn decode_ip_slot(slot: &[u8; 16], af: u8, af_inet: u8, af_inet6: u8) -> io::Result<IpAddr> {
    if af == af_inet {
        let mut octets = [0u8; 4];
        octets.copy_from_slice(&slot[..4]);
        Ok(IpAddr::V4(Ipv4Addr::from(octets)))
    } else if af == af_inet6 {
        Ok(IpAddr::V6(Ipv6Addr::from(*slot)))
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected PF address family",
        ))
    }
}

fn validate_redirect_pair(
    peer: SocketAddr,
    local: SocketAddr,
    af_inet: u8,
    af_inet6: u8,
) -> io::Result<(SocketAddr, SocketAddr, u8)> {
    let peer = canonicalize_addr(peer);
    let local = canonicalize_addr(local);
    let af = match (peer.ip(), local.ip()) {
        (IpAddr::V4(_), IpAddr::V4(_)) => af_inet,
        (IpAddr::V6(_), IpAddr::V6(_)) => af_inet6,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "redirect peer and local address families must match",
            ));
        }
    };
    Ok((peer, local, af))
}

fn finish_decoded_dst(ip: IpAddr, port: u16, local: SocketAddr) -> io::Result<SocketAddr> {
    if port == 0 || ip.is_unspecified() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "PF DIOCNATLOOK returned empty original destination",
        ));
    }
    let orig = canonicalize_addr(SocketAddr::new(ip, port));
    if orig == canonicalize_addr(local) {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "PF DIOCNATLOOK resolved to listener address (self-loop)",
        ));
    }
    match orig {
        SocketAddr::V4(v4) => Ok(SocketAddr::V4(SocketAddrV4::new(*v4.ip(), v4.port()))),
        SocketAddr::V6(v6) => Ok(SocketAddr::V6(SocketAddrV6::new(
            *v6.ip(),
            v6.port(),
            0,
            0,
        ))),
    }
}

/// Encodes a FreeBSD `pfioc_natlook` lookup request for `(peer, local)`.
///
/// # Errors
/// Returns `InvalidInput` if `peer` and `local` address families do not match.
pub fn encode_freebsd_natlook(
    peer: SocketAddr,
    local: SocketAddr,
    proto: u8,
    direction: u8,
) -> io::Result<FreeBsdPfiocNatlook> {
    let (peer, local, af) = validate_redirect_pair(peer, local, FREEBSD_AF_INET, FREEBSD_AF_INET6)?;
    Ok(FreeBsdPfiocNatlook {
        saddr: encode_ip_slot(peer.ip()),
        daddr: encode_ip_slot(local.ip()),
        rsaddr: [0; 16],
        rdaddr: [0; 16],
        sport: peer.port().to_be_bytes(),
        dport: local.port().to_be_bytes(),
        rsport: [0; 2],
        rdport: [0; 2],
        af,
        proto,
        direction,
        _pad: 0,
    })
}

/// Decodes a completed FreeBSD `pfioc_natlook` structure into the original destination address.
///
/// # Errors
/// Returns `InvalidData`, `AddrNotAvailable`, or `AddrInUse` for invalid, empty, or self-loop entries.
pub fn decode_freebsd_natlook(
    nl: &FreeBsdPfiocNatlook,
    local: SocketAddr,
) -> io::Result<SocketAddr> {
    let ip = decode_ip_slot(&nl.rdaddr, nl.af, FREEBSD_AF_INET, FREEBSD_AF_INET6)?;
    let port = u16::from_be_bytes(nl.rdport);
    finish_decoded_dst(ip, port, local)
}

/// Encodes a macOS / Darwin `pfioc_natlook` lookup request for `(peer, local)`.
///
/// # Errors
/// Returns `InvalidInput` if `peer` and `local` address families do not match.
pub fn encode_darwin_natlook(
    peer: SocketAddr,
    local: SocketAddr,
    proto: u8,
    direction: u8,
) -> io::Result<DarwinPfiocNatlook> {
    let (peer, local, af) = validate_redirect_pair(peer, local, DARWIN_AF_INET, DARWIN_AF_INET6)?;
    let sp = peer.port().to_be_bytes();
    let dp = local.port().to_be_bytes();
    Ok(DarwinPfiocNatlook {
        saddr: encode_ip_slot(peer.ip()),
        daddr: encode_ip_slot(local.ip()),
        rsaddr: [0; 16],
        rdaddr: [0; 16],
        sxport: [sp[0], sp[1], 0, 0],
        dxport: [dp[0], dp[1], 0, 0],
        rsxport: [0; 4],
        rdxport: [0; 4],
        af,
        proto,
        direction,
        _pad: 0,
    })
}

/// Decodes a completed macOS / Darwin `pfioc_natlook` structure into the original destination address.
///
/// # Errors
/// Returns `InvalidData`, `AddrNotAvailable`, or `AddrInUse` for invalid, empty, or self-loop entries.
pub fn decode_darwin_natlook(nl: &DarwinPfiocNatlook, local: SocketAddr) -> io::Result<SocketAddr> {
    let ip = decode_ip_slot(&nl.rdaddr, nl.af, DARWIN_AF_INET, DARWIN_AF_INET6)?;
    let port = u16::from_be_bytes([nl.rdxport[0], nl.rdxport[1]]);
    finish_decoded_dst(ip, port, local)
}

/// Queries `/dev/pf` via `DIOCNATLOOK` for the original TCP destination on FreeBSD or macOS.
///
/// # Errors
/// Returns `/dev/pf` open, `ioctl`, `NotFound`, or state decoding errors.
#[cfg(any(target_os = "freebsd", target_os = "macos"))]
pub fn get_pf_original_dst(peer: SocketAddr, local: SocketAddr) -> io::Result<SocketAddr> {
    use std::ffi::{c_int, c_ulong};
    use std::os::fd::AsRawFd;

    unsafe extern "C" {
        fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    }

    const ENOENT: i32 = 2;

    let pf = std::fs::File::open("/dev/pf")?;
    let fd = pf.as_raw_fd();

    #[cfg(target_os = "freebsd")]
    {
        let req = c_ulong::try_from(FREEBSD_DIOCNATLOOK)
            .map_err(|_| io::Error::other("DIOCNATLOOK constant overflows c_ulong"))?;
        for dir in [PF_OUT, PF_IN] {
            let mut nl = encode_freebsd_natlook(peer, local, PF_IPPROTO_TCP, dir)?;
            let rc = loop {
                // SAFETY: `fd` is a live `/dev/pf` descriptor owned by `pf`, and `&raw mut nl`
                // points to an initialized 76-byte `FreeBsdPfiocNatlook` matching `DIOCNATLOOK`.
                let rc = unsafe { ioctl(fd, req, &raw mut nl) };
                if rc < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break rc;
            };
            if rc == 0 {
                return decode_freebsd_natlook(&nl, local);
            }
            let err = io::Error::last_os_error();
            if dir == PF_OUT && err.raw_os_error() == Some(ENOENT) {
                continue;
            }
            return Err(err);
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "PF state entry not found",
        ))
    }

    #[cfg(target_os = "macos")]
    {
        let req = c_ulong::try_from(DARWIN_DIOCNATLOOK)
            .map_err(|_| io::Error::other("DIOCNATLOOK constant overflows c_ulong"))?;
        for dir in [PF_OUT, PF_IN] {
            let mut nl = encode_darwin_natlook(peer, local, PF_IPPROTO_TCP, dir)?;
            let rc = loop {
                // SAFETY: `fd` is a live `/dev/pf` descriptor owned by `pf`, and `&raw mut nl`
                // points to an initialized 84-byte `DarwinPfiocNatlook` matching `DIOCNATLOOK`.
                let rc = unsafe { ioctl(fd, req, &raw mut nl) };
                if rc < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break rc;
            };
            if rc == 0 {
                return decode_darwin_natlook(&nl, local);
            }
            let err = io::Error::last_os_error();
            if dir == PF_OUT && err.raw_os_error() == Some(ENOENT) {
                continue;
            }
            return Err(err);
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "PF state entry not found",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn freebsd_and_darwin_natlook_abi_sizes_and_ioctl_numbers_match_kernel() {
        assert_eq!(std::mem::size_of::<FreeBsdPfiocNatlook>(), 76);
        assert_eq!(std::mem::size_of::<DarwinPfiocNatlook>(), 84);
        assert_eq!(FREEBSD_DIOCNATLOOK, 0xc04c_4417);
        assert_eq!(DARWIN_DIOCNATLOOK, 0xc054_4417);
    }

    #[test]
    fn freebsd_natlook_roundtrips_ipv4_ipv6_and_rejects_self_loop() {
        let peer_v4: SocketAddr = "192.0.2.10:51234".parse().unwrap();
        let local_v4: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let mut nl = encode_freebsd_natlook(peer_v4, local_v4, PF_IPPROTO_TCP, PF_OUT).unwrap();
        assert_eq!(nl.af, FREEBSD_AF_INET);
        assert_eq!(nl.saddr[..4], [192, 0, 2, 10]);
        assert_eq!(nl.daddr[..4], [127, 0, 0, 1]);
        assert_eq!(nl.sport, 51234u16.to_be_bytes());
        assert_eq!(nl.dport, 12345u16.to_be_bytes());
        nl.rdaddr[..4].copy_from_slice(&[93, 184, 216, 34]);
        nl.rdport = 443u16.to_be_bytes();
        assert_eq!(
            decode_freebsd_natlook(&nl, local_v4).unwrap(),
            "93.184.216.34:443".parse::<SocketAddr>().unwrap()
        );

        let peer_v6: SocketAddr = "[2001:db8::10]:40000".parse().unwrap();
        let local_v6: SocketAddr = "[::1]:12345".parse().unwrap();
        let mut nl6 = encode_freebsd_natlook(peer_v6, local_v6, PF_IPPROTO_TCP, PF_IN).unwrap();
        assert_eq!(nl6.af, FREEBSD_AF_INET6);
        let dst_v6: Ipv6Addr = "2001:db8::99".parse().unwrap();
        nl6.rdaddr.copy_from_slice(&dst_v6.octets());
        nl6.rdport = 8443u16.to_be_bytes();
        assert_eq!(
            decode_freebsd_natlook(&nl6, local_v6).unwrap(),
            "[2001:db8::99]:8443".parse::<SocketAddr>().unwrap()
        );

        let mut loop_nl = encode_freebsd_natlook(peer_v4, local_v4, PF_IPPROTO_TCP, PF_OUT).unwrap();
        loop_nl.rdaddr[..4].copy_from_slice(&[127, 0, 0, 1]);
        loop_nl.rdport = 12345u16.to_be_bytes();
        assert_eq!(
            decode_freebsd_natlook(&loop_nl, local_v4).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
    }

    #[test]
    fn darwin_natlook_roundtrips_ipv4_ipv6_and_canonicalizes_mapped_v6() {
        let peer_mapped: SocketAddr = "[::ffff:198.51.100.7]:55555".parse().unwrap();
        let local_v4: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let mut nl = encode_darwin_natlook(peer_mapped, local_v4, PF_IPPROTO_TCP, PF_OUT).unwrap();
        assert_eq!(nl.af, DARWIN_AF_INET);
        assert_eq!(nl.saddr[..4], [198, 51, 100, 7]);
        nl.rdaddr[..4].copy_from_slice(&[1, 1, 1, 1]);
        nl.rdxport = [0x01, 0xbb, 0, 0];
        assert_eq!(
            decode_darwin_natlook(&nl, local_v4).unwrap(),
            "1.1.1.1:443".parse::<SocketAddr>().unwrap()
        );

        let peer_v6: SocketAddr = "[2001:db8::2]:44444".parse().unwrap();
        let local_v6: SocketAddr = "[::1]:12345".parse().unwrap();
        let mut nl6 = encode_darwin_natlook(peer_v6, local_v6, PF_IPPROTO_TCP, PF_IN).unwrap();
        assert_eq!(nl6.af, DARWIN_AF_INET6);
        let dst_v6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        nl6.rdaddr.copy_from_slice(&dst_v6.octets());
        nl6.rdxport = [0x00, 0x50, 0, 0];
        assert_eq!(
            decode_darwin_natlook(&nl6, local_v6).unwrap(),
            "[2606:4700:4700::1111]:80".parse::<SocketAddr>().unwrap()
        );
    }
}
