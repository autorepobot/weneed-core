// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Shared multi-IP failover primitives across QUIC, UDP, mKCP, and `WireGuard` outbounds.
//!
//! Provides RFC 8305 family-interleaved candidate selection (capped at 4 candidates by
//! default, with uncapped and [`DnsIpStrategy`]-aware variants) and cross-platform local
//! route / address-family unreachability classification backed by
//! [`PlatformIoErrorKind::from_io_error`] and [`PlatformNetworkError::is_local_unreachable`].

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV4};

use weneed_routing_core::DnsIpStrategy;

use crate::{PlatformIoErrorKind, PlatformNetworkError};

/// Default upper bound on interleaved failover candidates per dial target.
pub const MAX_FAILOVER_CANDIDATES: usize = 4;

/// Deduplicates canonical IP addresses while preserving the leading address family first
/// and interleaving IPv6/IPv4 candidates one-by-one (RFC 8305).
#[must_use]
pub fn interleave_ip_families(addrs: &[IpAddr]) -> Vec<IpAddr> {
    interleave_ips_with_strategy(addrs, None, usize::MAX)
}

/// Deduplicates canonical IP addresses, interleaves IPv6/IPv4 candidates one-by-one
/// starting with the leading candidate's family, and caps the output at `max_candidates`.
#[must_use]
pub fn interleave_ip_families_capped(addrs: &[IpAddr], max_candidates: usize) -> Vec<IpAddr> {
    interleave_ips_with_strategy(addrs, None, max_candidates)
}

/// Selects up to [`MAX_FAILOVER_CANDIDATES`] (4) deduplicated, RFC 8305 family-interleaved
/// IP address candidates.
#[must_use]
pub fn select_failover_ips(addrs: &[IpAddr]) -> Vec<IpAddr> {
    interleave_ips_with_strategy(addrs, None, MAX_FAILOVER_CANDIDATES)
}

/// Selects up to [`MAX_FAILOVER_CANDIDATES`] (4) deduplicated IP address candidates
/// filtered and interleaved according to `strategy`.
#[must_use]
pub fn select_failover_ips_with_strategy(
    addrs: &[IpAddr],
    strategy: Option<DnsIpStrategy>,
) -> Vec<IpAddr> {
    interleave_ips_with_strategy(addrs, strategy, MAX_FAILOVER_CANDIDATES)
}

/// Deduplicates canonical IP addresses, filters and interleaves them according to
/// `strategy`, and bounds the result to at most `max_candidates`.
#[must_use]
pub fn interleave_ips_with_strategy(
    addrs: &[IpAddr],
    strategy: Option<DnsIpStrategy>,
    max_candidates: usize,
) -> Vec<IpAddr> {
    if max_candidates == 0 || addrs.is_empty() {
        return Vec::new();
    }
    let mut v4s = VecDeque::new();
    let mut v6s = VecDeque::new();
    let mut first_is_v6 = None;
    for raw in addrs {
        let ip = raw.to_canonical();
        if first_is_v6.is_none() {
            first_is_v6 = Some(ip.is_ipv6());
        }
        if ip.is_ipv6() {
            if !v6s.contains(&ip) {
                v6s.push_back(ip);
            }
        } else if !v4s.contains(&ip) {
            v4s.push_back(ip);
        }
    }
    select_interleaved(v4s, v6s, first_is_v6.unwrap_or(false), strategy, max_candidates)
}

/// Deduplicates canonical socket addresses while preserving the leading address family
/// first and interleaving IPv6/IPv4 candidates one-by-one (RFC 8305).
#[must_use]
pub fn interleave_socket_addrs(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    interleave_socket_addrs_with_strategy(addrs, None, usize::MAX)
}

/// Deduplicates canonical socket addresses, interleaves IPv6/IPv4 candidates one-by-one
/// starting with the leading candidate's family, and caps the output at `max_candidates`.
#[must_use]
pub fn interleave_socket_addrs_capped(
    addrs: &[SocketAddr],
    max_candidates: usize,
) -> Vec<SocketAddr> {
    interleave_socket_addrs_with_strategy(addrs, None, max_candidates)
}

/// Selects up to [`MAX_FAILOVER_CANDIDATES`] (4) deduplicated, RFC 8305 family-interleaved
/// socket address candidates.
#[must_use]
pub fn select_failover_socket_addrs(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    interleave_socket_addrs_with_strategy(addrs, None, MAX_FAILOVER_CANDIDATES)
}

/// Selects up to [`MAX_FAILOVER_CANDIDATES`] (4) deduplicated socket address candidates
/// filtered and interleaved according to `strategy`.
#[must_use]
pub fn select_failover_socket_addrs_with_strategy(
    addrs: &[SocketAddr],
    strategy: Option<DnsIpStrategy>,
) -> Vec<SocketAddr> {
    interleave_socket_addrs_with_strategy(addrs, strategy, MAX_FAILOVER_CANDIDATES)
}

/// Deduplicates canonical socket addresses, filters and interleaves them according to
/// `strategy`, and bounds the result to at most `max_candidates`.
#[must_use]
pub fn interleave_socket_addrs_with_strategy(
    addrs: &[SocketAddr],
    strategy: Option<DnsIpStrategy>,
    max_candidates: usize,
) -> Vec<SocketAddr> {
    if max_candidates == 0 || addrs.is_empty() {
        return Vec::new();
    }
    let mut v4s = VecDeque::new();
    let mut v6s = VecDeque::new();
    let mut first_is_v6 = None;
    for raw in addrs {
        let canonical = canonical_socket_addr(*raw);
        if first_is_v6.is_none() {
            first_is_v6 = Some(canonical.is_ipv6());
        }
        if canonical.is_ipv6() {
            if !v6s.contains(&canonical) {
                v6s.push_back(canonical);
            }
        } else if !v4s.contains(&canonical) {
            v4s.push_back(canonical);
        }
    }
    select_interleaved(v4s, v6s, first_is_v6.unwrap_or(false), strategy, max_candidates)
}

const fn canonical_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) => SocketAddr::V4(v4),
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::V4(SocketAddrV4::new(v4, v6.port())),
            None => SocketAddr::V6(v6),
        },
    }
}

fn select_interleaved<T>(
    v4s: VecDeque<T>,
    v6s: VecDeque<T>,
    first_is_v6: bool,
    strategy: Option<DnsIpStrategy>,
    max_candidates: usize,
) -> Vec<T> {
    match strategy {
        Some(DnsIpStrategy::Ipv4Only) => v4s.into_iter().take(max_candidates).collect(),
        Some(DnsIpStrategy::Ipv6Only) => v6s.into_iter().take(max_candidates).collect(),
        Some(DnsIpStrategy::PreferIpv4) => interleave_queues(v4s, v6s, false, max_candidates),
        Some(DnsIpStrategy::PreferIpv6) => interleave_queues(v4s, v6s, true, max_candidates),
        Some(DnsIpStrategy::Dual) | None => {
            interleave_queues(v4s, v6s, first_is_v6, max_candidates)
        }
    }
}

fn interleave_queues<T>(
    v4s: VecDeque<T>,
    v6s: VecDeque<T>,
    prefer_v6: bool,
    max_candidates: usize,
) -> Vec<T> {
    let (mut primary, mut secondary) = if prefer_v6 { (v6s, v4s) } else { (v4s, v6s) };
    let cap = primary.len().saturating_add(secondary.len()).min(max_candidates);
    let mut out = Vec::with_capacity(cap);
    while out.len() < cap && (!primary.is_empty() || !secondary.is_empty()) {
        if let Some(item) = primary.pop_front() {
            out.push(item);
            if out.len() >= cap {
                break;
            }
        }
        if let Some(item) = secondary.pop_front() {
            out.push(item);
        }
    }
    out
}

/// Returns `true` if an [`io::ErrorKind`] indicates a local route, interface, bind-address,
/// permission, or address-family unreachability failure.
#[must_use]
pub const fn is_local_unreachable_io_error_kind(kind: io::ErrorKind) -> bool {
    PlatformIoErrorKind::from_io_error_kind(kind).is_local_unreachable()
}

/// Returns `true` if a platform raw OS error code indicates a local route, interface,
/// firewall/policy permission, or unsupported address-family failure.
#[must_use]
pub const fn is_local_unreachable_raw_os_error(code: i32) -> bool {
    matches!(
        PlatformIoErrorKind::from_raw_os_error(code),
        Some(kind) if kind.is_local_unreachable()
    )
}

/// Returns `true` if an [`io::Error`] indicates that the target address or address family
/// is locally unreachable (delegating 1:1 to [`PlatformIoErrorKind::from_io_error`] and
/// [`PlatformNetworkError::is_local_unreachable`] for wrapped platform errors).
#[must_use]
pub fn is_local_unreachable_io_error(error: &io::Error) -> bool {
    if PlatformIoErrorKind::from_io_error(error).is_local_unreachable() {
        return true;
    }
    if let Some(platform) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<PlatformNetworkError>())
    {
        return platform.is_local_unreachable();
    }
    false
}

/// Returns `true` if a [`PlatformIoErrorKind`] indicates a local route or address-family
/// unreachability failure.
#[must_use]
pub const fn is_local_unreachable_platform_io_kind(kind: PlatformIoErrorKind) -> bool {
    kind.is_local_unreachable()
}

/// Returns `true` if a [`PlatformNetworkError`] indicates a local route, bind source,
/// or address-family unreachability failure.
#[must_use]
pub const fn is_local_unreachable_platform_error(error: &PlatformNetworkError) -> bool {
    error.is_local_unreachable()
}

/// Returns `true` if a [`crate::vless_raw_state::VlessRawFailure`] indicates a local route,
/// bind source, or address-family unreachability failure.
#[cfg(feature = "experimental-vless-raw-async")]
#[must_use]
pub const fn is_local_unreachable_vless_failure(
    failure: &crate::vless_raw_state::VlessRawFailure,
) -> bool {
    use crate::vless_raw_state::VlessRawFailureKind as Kind;

    match failure.kind {
        Kind::Platform(err) => err.is_local_unreachable(),
        Kind::Io(kind) => {
            if is_local_unreachable_io_error_kind(kind) {
                return true;
            }
            matches!(failure.raw_os_error, Some(code) if is_local_unreachable_raw_os_error(code))
        }
        _ => matches!(failure.raw_os_error, Some(code) if is_local_unreachable_raw_os_error(code)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PlatformPolicyError;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn interleave_ips_deduplicates_preserves_leading_family_and_caps_at_four() {
        let v6_1 = IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().expect("valid v6"));
        let v6_2 = IpAddr::V6("2001:db8::2".parse::<Ipv6Addr>().expect("valid v6"));
        let v6_3 = IpAddr::V6("2001:db8::3".parse::<Ipv6Addr>().expect("valid v6"));
        let v4_1 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let v4_2 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        let v4_3 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3));
        let mapped_v4_1 = IpAddr::V6("::ffff:192.0.2.1".parse::<Ipv6Addr>().expect("valid mapped"));

        let raw_v6_lead = [v6_1, v6_2, v6_3, v6_1, mapped_v4_1, v4_1, v4_2, v4_3];
        assert_eq!(
            interleave_ip_families(&raw_v6_lead),
            vec![v6_1, v4_1, v6_2, v4_2, v6_3, v4_3]
        );
        assert_eq!(
            select_failover_ips(&raw_v6_lead),
            vec![v6_1, v4_1, v6_2, v4_2]
        );
        assert_eq!(
            select_failover_ips_with_strategy(&raw_v6_lead, Some(DnsIpStrategy::PreferIpv4)),
            vec![v4_1, v6_1, v4_2, v6_2]
        );
        assert_eq!(
            select_failover_ips_with_strategy(&raw_v6_lead, Some(DnsIpStrategy::Ipv4Only)),
            vec![v4_1, v4_2, v4_3]
        );
        assert_eq!(
            select_failover_ips_with_strategy(&raw_v6_lead, Some(DnsIpStrategy::Ipv6Only)),
            vec![v6_1, v6_2, v6_3]
        );

        let raw_v4_lead = [v4_1, v4_2, v4_3, v6_1, v6_2, v6_3];
        assert_eq!(
            select_failover_ips(&raw_v4_lead),
            vec![v4_1, v6_1, v4_2, v6_2]
        );
        assert_eq!(
            select_failover_ips_with_strategy(&raw_v4_lead, Some(DnsIpStrategy::PreferIpv6)),
            vec![v6_1, v4_1, v6_2, v4_2]
        );

        assert_eq!(interleave_ip_families_capped(&raw_v6_lead, 0), Vec::<IpAddr>::new());
        assert_eq!(interleave_ip_families_capped(&raw_v6_lead, 2), vec![v6_1, v4_1]);
    }

    #[test]
    fn interleave_socket_addrs_canonicalizes_deduplicates_and_caps_at_four() {
        let v6_1: SocketAddr = "[2001:db8::1]:443".parse().expect("valid v6 sock");
        let v6_2: SocketAddr = "[2001:db8::2]:443".parse().expect("valid v6 sock");
        let v6_3: SocketAddr = "[2001:db8::3]:443".parse().expect("valid v6 sock");
        let v4_1: SocketAddr = "192.0.2.1:443".parse().expect("valid v4 sock");
        let v4_2: SocketAddr = "192.0.2.2:443".parse().expect("valid v4 sock");
        let v4_alt_port: SocketAddr = "192.0.2.1:8443".parse().expect("valid v4 alt port");
        let mapped_v4_1: SocketAddr = "[::ffff:192.0.2.1]:443".parse().expect("valid mapped sock");

        let raw = [v6_1, v6_2, v6_3, mapped_v4_1, v4_1, v4_2, v4_alt_port];
        assert_eq!(
            interleave_socket_addrs(&raw),
            vec![v6_1, v4_1, v6_2, v4_2, v6_3, v4_alt_port]
        );
        assert_eq!(
            select_failover_socket_addrs(&raw),
            vec![v6_1, v4_1, v6_2, v4_2]
        );
        assert_eq!(
            select_failover_socket_addrs_with_strategy(&raw, Some(DnsIpStrategy::PreferIpv4)),
            vec![v4_1, v6_1, v4_2, v6_2]
        );
        assert_eq!(
            select_failover_socket_addrs_with_strategy(&raw, Some(DnsIpStrategy::Ipv6Only)),
            vec![v6_1, v6_2, v6_3]
        );

        // Preserve IPv6 link-local scope_id and flowinfo when unmapping IPv4-mapped only.
        let link_local = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1".parse::<Ipv6Addr>().expect("valid link-local"),
            443,
            7,
            42,
        ));
        let preserved = select_failover_socket_addrs(&[link_local, mapped_v4_1]);
        assert_eq!(preserved, vec![link_local, v4_1]);
        match preserved[0] {
            SocketAddr::V6(v6) => {
                assert_eq!(v6.scope_id(), 42);
                assert_eq!(v6.flowinfo(), 7);
            }
            SocketAddr::V4(_) => panic!("expected link-local IPv6 socket address"),
        }
    }

    #[test]
    fn local_unreachable_classifies_io_error_kinds_and_raw_os_codes() {
        for kind in [
            io::ErrorKind::NetworkUnreachable,
            io::ErrorKind::HostUnreachable,
            io::ErrorKind::AddrNotAvailable,
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::NetworkDown,
        ] {
            assert!(
                is_local_unreachable_io_error_kind(kind),
                "expected {kind:?} kind to be local unreachable"
            );
            let err = io::Error::from(kind);
            assert!(
                is_local_unreachable_io_error(&err),
                "expected {kind:?} to be classified as local unreachable"
            );
        }

        for non_unreachable in [
            io::ErrorKind::ConnectionRefused,
            io::ErrorKind::TimedOut,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::WouldBlock,
            io::ErrorKind::AddrInUse,
            io::ErrorKind::BrokenPipe,
            io::ErrorKind::UnexpectedEof,
        ] {
            assert!(
                !is_local_unreachable_io_error_kind(non_unreachable),
                "expected {non_unreachable:?} kind NOT to be local unreachable"
            );
            let err = io::Error::from(non_unreachable);
            assert!(
                !is_local_unreachable_io_error(&err),
                "expected {non_unreachable:?} NOT to be classified as local unreachable"
            );
        }

        #[cfg(unix)]
        for (code, expected_kind) in [
            (libc::ENETUNREACH, PlatformIoErrorKind::NetworkUnreachable),
            (libc::EHOSTUNREACH, PlatformIoErrorKind::HostUnreachable),
            (libc::EADDRNOTAVAIL, PlatformIoErrorKind::AddressNotAvailable),
            (libc::EACCES, PlatformIoErrorKind::PermissionDenied),
            (libc::EPERM, PlatformIoErrorKind::PermissionDenied),
            (libc::EAFNOSUPPORT, PlatformIoErrorKind::AddressFamilyNotSupported),
            (libc::ENETDOWN, PlatformIoErrorKind::NetworkDown),
            (libc::EHOSTDOWN, PlatformIoErrorKind::HostDown),
        ] {
            let err = io::Error::from_raw_os_error(code);
            assert_eq!(PlatformIoErrorKind::from_io_error(&err), expected_kind);
            assert!(
                is_local_unreachable_io_error(&err),
                "expected unix raw os error {code} to be classified as local unreachable"
            );
        }

        #[cfg(windows)]
        for (code, expected_kind) in [
            (5, PlatformIoErrorKind::PermissionDenied),
            (10013, PlatformIoErrorKind::PermissionDenied),
            (10047, PlatformIoErrorKind::AddressFamilyNotSupported),
            (10049, PlatformIoErrorKind::AddressNotAvailable),
            (10050, PlatformIoErrorKind::NetworkDown),
            (10051, PlatformIoErrorKind::NetworkUnreachable),
            (10064, PlatformIoErrorKind::HostDown),
            (10065, PlatformIoErrorKind::HostUnreachable),
            (1231, PlatformIoErrorKind::NetworkUnreachable),
            (1232, PlatformIoErrorKind::HostUnreachable),
        ] {
            let err = io::Error::from_raw_os_error(code);
            assert_eq!(PlatformIoErrorKind::from_io_error(&err), expected_kind);
            assert!(
                is_local_unreachable_io_error(&err),
                "expected windows raw os error {code} to be classified as local unreachable"
            );
        }
    }

    #[test]
    fn local_unreachable_classifies_platform_errors() {

        assert!(is_local_unreachable_platform_error(
            &PlatformNetworkError::SourceFamilyMismatch
        ));
        assert!(is_local_unreachable_platform_error(
            &PlatformNetworkError::PolicyDenied {
                reason: PlatformPolicyError::SourceAddressUnavailable,
            }
        ));
        assert!(!is_local_unreachable_platform_error(
            &PlatformNetworkError::PolicyDenied {
                reason: PlatformPolicyError::Denied,
            }
        ));
        assert!(is_local_unreachable_platform_error(
            &PlatformNetworkError::Create {
                kind: PlatformIoErrorKind::AddressFamilyNotSupported,
            }
        ));
        assert!(is_local_unreachable_platform_error(
            &PlatformNetworkError::Bind {
                kind: PlatformIoErrorKind::AddressNotAvailable,
            }
        ));
        assert!(is_local_unreachable_platform_error(
            &PlatformNetworkError::Connect {
                kind: PlatformIoErrorKind::NetworkDown,
            }
        ));
        assert!(is_local_unreachable_platform_error(
            &PlatformNetworkError::Connect {
                kind: PlatformIoErrorKind::HostDown,
            }
        ));
        assert!(is_local_unreachable_io_error(&io::Error::other(
            PlatformNetworkError::SourceFamilyMismatch
        )));
        assert!(!is_local_unreachable_platform_error(
            &PlatformNetworkError::Create {
                kind: PlatformIoErrorKind::Other,
            }
        ));
        assert!(!is_local_unreachable_platform_error(
            &PlatformNetworkError::QuicMemoryLimit
        ));
        assert!(!is_local_unreachable_platform_error(
            &PlatformNetworkError::OutboundSocketLimit
        ));
        assert!(!is_local_unreachable_platform_error(
            &PlatformNetworkError::Connect {
                kind: PlatformIoErrorKind::ConnectionRefused,
            }
        ));
        assert!(!is_local_unreachable_platform_error(
            &PlatformNetworkError::Connect {
                kind: PlatformIoErrorKind::TimedOut,
            }
        ));
        assert!(!is_local_unreachable_platform_error(
            &PlatformNetworkError::Connect {
                kind: PlatformIoErrorKind::Other,
            }
        ));
    }
}
