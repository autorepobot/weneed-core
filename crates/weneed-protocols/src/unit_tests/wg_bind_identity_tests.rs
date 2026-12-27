// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

fn retained_platform(input: PlatformNetworkError) -> Option<PlatformNetworkError> {
    let converted = platform_network_err_to_io(input);
    let inner = converted.get_ref()?;
    inner.downcast_ref::<PlatformNetworkError>().copied()
}

fn converted_kind(input: PlatformNetworkError) -> io::ErrorKind {
    platform_network_err_to_io(input).kind()
}

fn converted_local_unreachable(input: PlatformNetworkError) -> bool {
    crate::dial_failover::is_local_unreachable_io_error(&platform_network_err_to_io(input))
}

#[test]
fn policy_and_family_bind_errors_preserve_platform_identity() {
    assert!(
        retained_platform(PlatformNetworkError::Create {
            kind: PlatformIoErrorKind::ConnectionRefused
        }) == Some(PlatformNetworkError::Create {
            kind: PlatformIoErrorKind::ConnectionRefused
        }),
        "WireGuard UDP bind conversion must retain typed PlatformNetworkError identity and local-unreachable semantics"
    );
    assert!(
        retained_platform(PlatformNetworkError::Create {
            kind: PlatformIoErrorKind::NetworkUnreachable
        }) == Some(PlatformNetworkError::Create {
            kind: PlatformIoErrorKind::NetworkUnreachable
        }),
        "WireGuard UDP bind conversion must retain typed PlatformNetworkError identity and local-unreachable semantics"
    );
    assert!(
        retained_platform(PlatformNetworkError::Create {
            kind: PlatformIoErrorKind::HostUnreachable
        }) == Some(PlatformNetworkError::Create {
            kind: PlatformIoErrorKind::HostUnreachable
        }),
        "WireGuard UDP bind conversion must retain typed PlatformNetworkError identity and local-unreachable semantics"
    );
    assert!(
        retained_platform(PlatformNetworkError::Create {
            kind: PlatformIoErrorKind::NetworkDown
        }) == Some(PlatformNetworkError::Create {
            kind: PlatformIoErrorKind::NetworkDown
        }),
        "WireGuard UDP bind conversion must retain typed PlatformNetworkError identity and local-unreachable semantics"
    );
    assert!(
        retained_platform(PlatformNetworkError::Create {
            kind: PlatformIoErrorKind::HostDown
        }) == Some(PlatformNetworkError::Create {
            kind: PlatformIoErrorKind::HostDown
        }),
        "WireGuard UDP bind conversion must retain typed PlatformNetworkError identity and local-unreachable semantics"
    );
    assert!(
        retained_platform(PlatformNetworkError::Create {
            kind: PlatformIoErrorKind::AddressFamilyNotSupported
        }) == Some(PlatformNetworkError::Create {
            kind: PlatformIoErrorKind::AddressFamilyNotSupported
        }),
        "WireGuard UDP bind conversion must retain typed PlatformNetworkError identity and local-unreachable semantics"
    );
    assert!(
        retained_platform(PlatformNetworkError::Create {
            kind: PlatformIoErrorKind::PermissionDenied
        }) == Some(PlatformNetworkError::Create {
            kind: PlatformIoErrorKind::PermissionDenied
        }),
        "WireGuard UDP bind conversion must retain typed PlatformNetworkError identity and local-unreachable semantics"
    );
}

#[test]
fn kind_mappings_and_non_local_negative_controls_stay_stable() {
    assert_eq!(
        converted_kind(PlatformNetworkError::Create {
            kind: PlatformIoErrorKind::ConnectionRefused
        }),
        io::ErrorKind::ConnectionRefused
    );
    assert_eq!(
        converted_kind(PlatformNetworkError::Create {
            kind: PlatformIoErrorKind::NetworkUnreachable
        }),
        io::ErrorKind::NetworkUnreachable
    );
    assert_eq!(
        converted_kind(PlatformNetworkError::Create {
            kind: PlatformIoErrorKind::HostUnreachable
        }),
        io::ErrorKind::HostUnreachable
    );
    assert_eq!(
        converted_kind(PlatformNetworkError::Create {
            kind: PlatformIoErrorKind::NetworkDown
        }),
        io::ErrorKind::NetworkDown
    );
    assert_eq!(
        converted_kind(PlatformNetworkError::Create {
            kind: PlatformIoErrorKind::HostDown
        }),
        io::ErrorKind::HostUnreachable
    );
    assert_eq!(
        converted_kind(PlatformNetworkError::Create {
            kind: PlatformIoErrorKind::AddressFamilyNotSupported
        }),
        io::ErrorKind::AddrNotAvailable
    );
    assert_eq!(
        converted_kind(PlatformNetworkError::Create {
            kind: PlatformIoErrorKind::PermissionDenied
        }),
        io::ErrorKind::PermissionDenied
    );
    assert!(!converted_local_unreachable(PlatformNetworkError::Create {
        kind: PlatformIoErrorKind::AddressInUse
    }));
    assert!(!converted_local_unreachable(PlatformNetworkError::Create {
        kind: PlatformIoErrorKind::TimedOut
    }));
    assert!(!converted_local_unreachable(PlatformNetworkError::Bind {
        kind: PlatformIoErrorKind::ConnectionRefused
    }));
    assert!(!converted_local_unreachable(PlatformNetworkError::Bind {
        kind: PlatformIoErrorKind::AddressInUse
    }));
    assert!(!converted_local_unreachable(PlatformNetworkError::Bind {
        kind: PlatformIoErrorKind::TimedOut
    }));
    assert!(!converted_local_unreachable(
        PlatformNetworkError::Connect {
            kind: PlatformIoErrorKind::ConnectionRefused
        }
    ));
    assert!(!converted_local_unreachable(
        PlatformNetworkError::Connect {
            kind: PlatformIoErrorKind::AddressInUse
        }
    ));
    assert!(converted_local_unreachable(PlatformNetworkError::Create {
        kind: PlatformIoErrorKind::AddressNotAvailable
    }));
    assert!(converted_local_unreachable(PlatformNetworkError::Bind {
        kind: PlatformIoErrorKind::NetworkUnreachable
    }));
    assert!(converted_local_unreachable(PlatformNetworkError::Bind {
        kind: PlatformIoErrorKind::HostUnreachable
    }));
    assert!(converted_local_unreachable(PlatformNetworkError::Bind {
        kind: PlatformIoErrorKind::NetworkDown
    }));
}
