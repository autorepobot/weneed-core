// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, Ipv6Addr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};

// Range 18000..32000 sits below OS ephemeral port ranges on Linux (32768+),
// Windows/macOS/FreeBSD (49152+), preventing concurrent `bind(0)` calls from
// colliding with reserved test listener ports before `Core::start()`.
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
    for _ in 0..SPAN {
        if let Ok(socket) = UdpSocket::bind((Ipv4Addr::LOCALHOST, next_candidate())) {
            return socket;
        }
    }
    panic!("test IPv4 UDP range exhausted");
}

/// Finds an IPv4 UDP port for loopback tests.
///
/// # Panics
/// Panics if the test range is exhausted or the bound address is unavailable.
#[must_use]
pub fn free_v4_udp_port() -> u16 {
    reserve_v4_udp().local_addr().unwrap().port()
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

/// Finds a loopback port available for both IPv4 TCP and UDP.
///
/// # Panics
/// Panics if the test range is exhausted or the bound address is unavailable.
#[must_use]
pub fn free_v4_tcp_udp_port() -> u16 {
    for _ in 0..SPAN {
        let port = next_candidate();
        if let Ok(_tcp) = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            && UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_ok()
        {
            return port;
        }
    }
    panic!("failed to allocate a port available on both TCP and UDP");
}
