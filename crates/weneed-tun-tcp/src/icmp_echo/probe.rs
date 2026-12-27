// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Host capability checks for tests which require an actual loopback echo.
//! Echo timeouts are always failures. Windows may deny loopback traffic
//! separately from socket creation.

use std::io;
use std::net::{IpAddr, UdpSocket};

/// Check whether a local echo fixture can open the same native endpoint as
/// the sender. The call does not send a packet or reserve a caller's socket.
///
/// # Errors
/// Returns unexpected socket errors and rejects non-loopback addresses.
pub fn loopback_available(target: IpAddr) -> io::Result<bool> {
    if !target.is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a loopback IP address",
        ));
    }
    if target.is_ipv6() {
        match UdpSocket::bind((target, 0)) {
            Ok(_listener) => {}
            Err(error)
                if error.kind() == io::ErrorKind::AddrNotAvailable
                    || socket_unavailable(&error) =>
            {
                eprintln!("IPv6 loopback unavailable: {error}");
                return Ok(false);
            }
            Err(error) => return Err(error),
        }
    }
    super::platform::probe_echo(target.is_ipv6())
}

pub(super) fn socket_unavailable(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::PermissionDenied | io::ErrorKind::Unsupported
    ) {
        return true;
    }
    // Protocol type, protocol support, socket type, operation, protocol
    // family and address family. Invalid options and resource errors fail.
    let code = error.raw_os_error();
    if cfg!(windows) {
        matches!(code, Some(50 | 10_041 | 10_043..=10_047))
    } else if cfg!(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd"
    )) {
        matches!(code, Some(41 | 43..=47))
    } else if cfg!(any(target_os = "linux", target_os = "android")) {
        matches!(code, Some(91 | 93..=97))
    } else {
        false
    }
}

#[cfg(unix)]
pub(super) fn require_unavailable(errors: &(io::Error, io::Error)) -> io::Result<()> {
    let (datagram, raw) = errors;
    if socket_unavailable(datagram) && socket_unavailable(raw) {
        return Ok(());
    }
    let kind = if socket_unavailable(datagram) {
        raw.kind()
    } else {
        datagram.kind()
    };
    Err(io::Error::new(
        kind,
        format!("unexpected ICMP socket failure (DGRAM: {datagram}, RAW: {raw})"),
    ))
}

#[cfg(all(test, windows))]
fn restricted_ipv6(
    target: IpAddr,
    error: &io::Error,
    control: impl FnOnce() -> io::Result<()>,
) -> io::Result<bool> {
    const IP_GENERAL_FAILURE: i32 = 11_050;
    const WSAEACCES: i32 = 10_013;
    if target != IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
        || error.raw_os_error() != Some(IP_GENERAL_FAILURE)
    {
        return Ok(false);
    }
    match control() {
        Ok(()) => Ok(false),
        Err(denied) if denied.raw_os_error() == Some(WSAEACCES) => Ok(true),
        Err(other) => Err(other),
    }
}

#[cfg(all(test, windows))]
pub(super) fn ipv6_policy_denied(target: IpAddr, error: &io::Error) -> io::Result<bool> {
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;
    // Binding ::1 and opening an ICMP handle can both succeed on hosts
    // that deny IPv6 loopback traffic. A generic status alone proves nothing.
    let denied = restricted_ipv6(target, error, || {
        let listener = TcpListener::bind((target, 0)).map_err(io::Error::other)?;
        let address = listener.local_addr().map_err(io::Error::other)?;
        TcpStream::connect_timeout(&address, Duration::from_secs(10)).map(drop)
    })?;
    if denied {
        eprintln!(
            "Restricted loopback {target}, ICMP {error}, independent TCP connect WSAEACCES (10013)"
        );
    }
    Ok(denied)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn the_fixture_never_accepts_timeouts_or_unexpected_socket_errors() {
        for kind in [
            io::ErrorKind::TimedOut,
            io::ErrorKind::InvalidInput,
            io::ErrorKind::OutOfMemory,
            io::ErrorKind::BrokenPipe,
        ] {
            assert!(
                !socket_unavailable(&kind.into()),
                "unexpected error {kind:?}"
            );
        }
        assert!(socket_unavailable(&io::ErrorKind::Unsupported.into()));
        assert!(socket_unavailable(&io::ErrorKind::PermissionDenied.into()));
        for target in [
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        ] {
            assert_eq!(
                loopback_available(target)
                    .expect_err("loopback only")
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn icmp_socket_probe_only_skips_expected_failures() {
        use super::super::platform::select_echo_socket;
        use std::cell::Cell;
        let calls = Cell::new(0);
        let (first, raw) = select_echo_socket(|kind| {
            calls.set(calls.get() + 1);
            Ok(kind)
        })
        .expect("datagram socket");
        assert_eq!((first, raw, calls.get()), (2, false, 1));
        let unsupported = || {
            if cfg!(any(
                target_os = "ios",
                target_os = "macos",
                target_os = "freebsd"
            )) {
                io::Error::from_raw_os_error(43)
            } else if cfg!(any(target_os = "linux", target_os = "android")) {
                io::Error::from_raw_os_error(93)
            } else {
                io::Error::from(io::ErrorKind::Unsupported)
            }
        };
        let denied = || io::Error::from_raw_os_error(1);
        let fallback = select_echo_socket(|kind| {
            if kind == first {
                Err(unsupported())
            } else {
                Ok(kind)
            }
        });
        assert_eq!(fallback.expect("raw fallback"), (3, true));
        let blocked = select_echo_socket::<()>(|kind| {
            Err(if kind == first {
                unsupported()
            } else {
                denied()
            })
        });
        require_unavailable(&blocked.expect_err("both unavailable")).expect("recognized errors");
        let restricted = select_echo_socket::<()>(|_| Err(denied())).expect_err("denied");
        require_unavailable(&restricted).expect("restricted host");
        for failed in [2, 3] {
            let outcome = select_echo_socket::<()>(|kind| {
                Err(if kind == failed {
                    io::ErrorKind::OutOfMemory.into()
                } else {
                    denied()
                })
            });
            assert_eq!(
                require_unavailable(&outcome.expect_err("both attempts failed"))
                    .expect_err("resource error")
                    .kind(),
                io::ErrorKind::OutOfMemory
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn general_failure_requires_an_independently_denied_ipv6_loopback_connection() {
        let local = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let generic = io::Error::from_raw_os_error(11_050);
        let denied = || Err(io::Error::from_raw_os_error(10_013));
        assert!(!socket_unavailable(&generic));
        assert!(!restricted_ipv6(local, &generic, || Ok(())).expect("control is available"));
        assert!(restricted_ipv6(local, &generic, denied).expect("explicit denial"));
        assert!(!restricted_ipv6(IpAddr::V4(Ipv4Addr::LOCALHOST), &generic, denied).expect("IPv4"));
        assert!(
            !restricted_ipv6(local, &io::Error::from_raw_os_error(11_010), denied)
                .expect("timeout")
        );
        let failed = restricted_ipv6(local, &generic, || Err(io::ErrorKind::TimedOut.into()));
        assert_eq!(
            failed.expect_err("control timeout").kind(),
            io::ErrorKind::TimedOut
        );
    }
}
