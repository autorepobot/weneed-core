// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(any(target_os = "linux", target_os = "freebsd", target_os = "macos"))]

use std::net::{Ipv4Addr, UdpSocket};

fn independently_count_open_fds() -> u64 {
    // SAFETY: getdtablesize queries the process's descriptor limit.
    let limit = unsafe { libc::getdtablesize() };
    assert!(limit > 0);
    let count = (0..limit)
        .filter(|&fd| {
            // SAFETY: F_GETFD takes no variadic argument and never dereferences a pointer.
            if unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0 {
                return true;
            }
            let error = std::io::Error::last_os_error();
            assert_eq!(
                error.raw_os_error(),
                Some(libc::EBADF),
                "query FD {fd}: {error}"
            );
            false
        })
        .count();
    u64::try_from(count).expect("FD count fits in u64")
}

// Keep this as the sole test in its own integration-test process so that
// unrelated tests cannot open or close descriptors while it measures them.
#[test]
fn process_open_fds_matches_live_descriptors() {
    let baseline = independently_count_open_fds();
    assert_eq!(weneed_network_source::process_open_fds(), Some(baseline));

    let first = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("first UDP socket");
    assert_eq!(
        weneed_network_source::process_open_fds(),
        Some(baseline + 1)
    );

    let second = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("second UDP socket");
    assert_eq!(
        weneed_network_source::process_open_fds(),
        Some(baseline + 2)
    );

    drop(second);
    assert_eq!(
        weneed_network_source::process_open_fds(),
        Some(baseline + 1)
    );
    drop(first);
    assert_eq!(weneed_network_source::process_open_fds(), Some(baseline));
}
