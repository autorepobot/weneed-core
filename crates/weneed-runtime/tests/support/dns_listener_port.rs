// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{TcpListener, UdpSocket};

/// Keep both sockets until the DNS listener is ready to bind.
pub(super) fn reserve() -> (u16, (TcpListener, UdpSocket)) {
    let pair = weneed_protocols::test_ports::reserve_v4_tcp_udp().expect("DNS listener port");
    (pair.0.local_addr().expect("DNS listener address").port(), pair)
}
