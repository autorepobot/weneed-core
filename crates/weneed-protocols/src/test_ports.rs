// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};

// Stay below the usual ephemeral ranges. Only a live socket reserves a port.
// Port numbers alone can still be claimed by other processes before startup.
const BASE: u16 = 18_000;
const SPAN: u16 = 14_000;
static NEXT_OFFSET: AtomicUsize = AtomicUsize::new(0);

fn next_candidate() -> u16 {
    // Concurrent test binaries should start at different points in the
    // range. Keep one sequence across IPv4/IPv6 and TCP/UDP.
    let start = std::process::id().wrapping_mul(7919) % u32::from(SPAN);
    let offset = NEXT_OFFSET.fetch_add(1, Ordering::Relaxed) % usize::from(SPAN);
    BASE + (u16::try_from(start).unwrap() + u16::try_from(offset).unwrap()) % SPAN
}

/// Reserves a loopback TCP listener outside the ephemeral port range.
///
/// # Errors
/// Returns an address error if the entire test range is in use.
pub fn reserve_v4_tcp() -> std::io::Result<TcpListener> {
    for _ in 0..SPAN {
        if let Ok(listener) = TcpListener::bind((Ipv4Addr::LOCALHOST, next_candidate())) {
            return Ok(listener);
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AddrNotAvailable,
        "test TCP range exhausted",
    ))
}

/// Finds an IPv4 TCP port for loopback tests.
///
/// # Panics
/// Panics if the test range is exhausted or the bound address is unavailable.
#[must_use]
pub fn free_v4_tcp_port() -> u16 {
    reserve_v4_tcp().unwrap().local_addr().unwrap().port()
}

/// Finds an IPv6 TCP port for loopback tests.
///
/// # Panics
/// Panics if the test range is exhausted or the bound address is unavailable.
#[must_use]
pub fn free_v6_tcp_port() -> u16 {
    for _ in 0..SPAN {
        let port = next_candidate();
        if TcpListener::bind((Ipv6Addr::LOCALHOST, port)).is_ok() {
            return port;
        }
    }
    panic!("test IPv6 TCP range exhausted");
}

/// Finds an IPv4 UDP socket for loopback tests.
///
/// # Panics
/// Panics if the test range is exhausted or the bound address is unavailable.
#[must_use]
pub fn reserve_v4_udp() -> UdpSocket {
    reserve_udp(Ipv4Addr::LOCALHOST.into()).expect("test IPv4 UDP port")
}

/// Reserves a socket for fixtures that probe IPv6 loopback support.
///
/// # Errors
/// Returns a bind error if IPv6 is unavailable or the test range is exhausted.
pub fn reserve_v6_udp() -> std::io::Result<UdpSocket> {
    reserve_udp(Ipv6Addr::LOCALHOST.into())
}

fn reserve_udp(address: IpAddr) -> std::io::Result<UdpSocket> {
    for _ in 0..SPAN {
        match UdpSocket::bind((address, next_candidate())) {
            Ok(socket) => return Ok(socket),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
                ) => {}
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AddrNotAvailable,
        format!("test UDP range exhausted on {address}"),
    ))
}

/// Finds an IPv4 UDP port for loopback tests.
///
/// # Panics
/// Panics if the test range is exhausted or the bound address is unavailable.
#[must_use]
pub fn free_v4_udp_port() -> u16 {
    reserve_v4_udp().local_addr().unwrap().port()
}

/// Finds an IPv6 UDP port for loopback tests.
///
/// # Panics
/// Panics if the test range is exhausted or the bound address is unavailable.
#[must_use]
pub fn free_v6_udp_port() -> u16 {
    reserve_v6_udp().unwrap().local_addr().unwrap().port()
}

#[test]
fn test_reservations_survive_parallel_ephemeral_binds() {
    let tcp = reserve_v4_tcp().unwrap();
    let udp = reserve_v4_udp();
    let tcp_addr = tcp.local_addr().unwrap();
    let udp_addr = udp.local_addr().unwrap();
    assert!((BASE..BASE + SPAN).contains(&tcp_addr.port()));
    assert!((BASE..BASE + SPAN).contains(&udp_addr.port()));
    assert_ne!(tcp_addr.port(), udp_addr.port());
    let _other_tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let _other_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    drop((tcp, udp));
    let _rebound_tcp = TcpListener::bind(tcp_addr).unwrap();
    let _rebound_udp = UdpSocket::bind(udp_addr).unwrap();
}

/// Keeps the same loopback port bound on both TCP and UDP.
///
/// # Errors
/// Returns an address error if no dual reservation is available.
pub fn reserve_v4_tcp_udp() -> std::io::Result<(TcpListener, UdpSocket)> {
    for _ in 0..SPAN {
        let addr = (Ipv4Addr::LOCALHOST, next_candidate());
        if let Ok(tcp) = TcpListener::bind(addr)
            && let Ok(udp) = UdpSocket::bind(addr)
        {
            return Ok((tcp, udp));
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AddrNotAvailable,
        "test TCP/UDP range exhausted",
    ))
}

/// Finds a loopback port available for both IPv4 TCP and UDP.
///
/// # Panics
/// Panics if the test range is exhausted or the bound address is unavailable.
#[must_use]
pub fn free_v4_tcp_udp_port() -> u16 {
    reserve_v4_tcp_udp().unwrap().0.local_addr().unwrap().port()
}

#[test]
fn paired_reservations_hold_both_protocols_on_distinct_ports() {
    let (tcp, udp) = reserve_v4_tcp_udp().unwrap();
    let (other_tcp, other_udp) = reserve_v4_tcp_udp().unwrap();
    let first = tcp.local_addr().unwrap();
    let second = other_tcp.local_addr().unwrap();
    assert_ne!(first, second);
    assert_eq!(udp.local_addr().unwrap(), first);
    assert_eq!(other_udp.local_addr().unwrap(), second);
    assert!((BASE..BASE + SPAN).contains(&first.port()));
    assert!((BASE..BASE + SPAN).contains(&second.port()));
}
