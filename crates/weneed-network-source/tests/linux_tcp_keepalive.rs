// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(target_os = "linux")]

use std::os::fd::AsRawFd;

use socket2::SockRef;
use weneed_network_source::SocketTuningOptions;
use weneed_network_source::linux::{apply_linux_socket_tuning_fd, bind_linux_tcp_listener_tuned};

#[test]
fn keepalive_warns_per_rejected_option_and_applies_the_other() {
    let options = |idle, interval| SocketTuningOptions {
        is_tcp: true,
        tcp_keep_alive: Some((idle, interval)),
        ..Default::default()
    };
    let (listener, warnings) =
        bind_linux_tcp_listener_tuned(([127, 0, 0, 1], 0).into(), &options(120, 30), 16)
            .expect("bind listener with keepalive");
    let socket = SockRef::from(&listener);
    let times = || {
        (
            socket
                .tcp_keepalive_time()
                .expect("read idle interval")
                .as_secs(),
            socket
                .tcp_keepalive_interval()
                .expect("read probe interval")
                .as_secs(),
        )
    };
    assert!(warnings.is_empty(), "{warnings:?}");
    assert!(socket.keepalive().expect("read SO_KEEPALIVE"));
    assert_eq!(times(), (120, 30));

    for (idle, interval, expected, field) in [
        (86_400, 40, (120, 40), "TCP_KEEPIDLE(86400)"),
        (180, 86_400, (180, 40), "TCP_KEEPINTVL(86400)"),
    ] {
        let warnings =
            apply_linux_socket_tuning_fd(listener.as_raw_fd(), &options(idle, interval), true)
                .expect("degrade only the invalid option");
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].starts_with(field), "{warnings:?}");
        assert_eq!(times(), expected);
    }
}
