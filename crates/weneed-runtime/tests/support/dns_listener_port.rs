// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{Ipv4Addr, TcpListener, UdpSocket};

/// Keep both sockets until the DNS listener is ready to bind. The two
/// ephemeral port allocators can have different unavailable ranges.
pub(super) fn reserve() -> (u16, (TcpListener, UdpSocket)) {
    let mut last_error = None;
    for _ in 0..256 {
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind UDP candidate");
        let addr = udp.local_addr().expect("UDP address");
        if let Ok(tcp) = TcpListener::bind(addr) {
            return (addr.port(), (tcp, udp));
        }
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind TCP candidate");
        let addr = tcp.local_addr().expect("TCP address");
        match UdpSocket::bind(addr) {
            Ok(udp) => return (addr.port(), (tcp, udp)),
            Err(error) => last_error = Some(error),
        }
    }
    panic!("could not reserve a DNS port for TCP and UDP: {last_error:?}");
}
