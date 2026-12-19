// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Physical socket identities for policy coverage and audit accounting.

use super::PlatformSocketKind;

// A purpose, its compiled availability and its socket kind must agree.
// The bit index is internal to the process. Duplicate positions fail to compile.
macro_rules! socket_purposes {
    ($(
        #[doc = $description:literal]
        $(#[cfg($available:meta)])?
        $name:ident = $index:literal => $kind:ident,
    )+) => {
        /// Physical outbound purpose used for policy coverage and audit accounting.
        #[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
        #[repr(u8)]
        pub enum PlatformNetworkPurpose {
            $(
                #[doc = $description]
                $(#[cfg($available)])?
                $name = $index,
            )+
        }

        impl PlatformNetworkPurpose {
            const COMPILED: &'static [Self] = &[$(
                $(#[cfg($available)])?
                Self::$name,
            )+];

            pub(super) const fn socket_kind(self) -> PlatformSocketKind {
                match self {
                    $(
                        $(#[cfg($available)])?
                        Self::$name => PlatformSocketKind::$kind,
                    )+
                }
            }

            const fn bit(self) -> u32 {
                1_u32 << self as u8
            }
        }
    }
}

socket_purposes! {
    /// Direct/Freedom target TCP.
    FreedomTcp = 0 => Tcp,
    /// Application UDP, independently covered and audited from DNS UDP.
    FreedomUdp = 6 => Udp,
    /// VLESS mKCP carrier UDP, independently covered from application UDP.
    #[cfg(feature = "transport-mkcp")]
    VlessMkcpUdp = 10 => Udp,
    /// VLESS QUIC carrier UDP, with a separate protection purpose.
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    VlessQuicUdp = 11 => Udp,
    /// Reality physical TCP.
    RealityTcp = 1 => Tcp,
    /// Explicit VLESS raw physical TCP (without Reality).
    #[cfg(feature = "experimental-vless-raw-async")]
    VlessRawTcp = 5 => Tcp,
    /// `AnyTLS` physical TCP, independently covered from VLESS raw TCP.
    #[cfg(feature = "transport-anytls")]
    AnyTlsTcp = 7 => Tcp,
    /// `Hysteria 2` carrier UDP, independently covered from VLESS QUIC/DNS UDP.
    #[cfg(feature = "transport-hysteria2")]
    Hysteria2Udp = 13 => Udp,
    /// `TUIC v5` carrier UDP, independently covered from Hysteria 2 / VLESS QUIC / DNS UDP.
    #[cfg(feature = "transport-tuic")]
    TuicUdp = 15 => Udp,
    /// `Nowhere` physical TCP carrier (`TLS 1.3` with optional Morph stream masking).
    #[cfg(feature = "transport-nowhere")]
    NowhereTcp = 16 => Tcp,
    /// `Nowhere` physical UDP carrier (`QUIC v1` with optional Morph datagram masking).
    #[cfg(all(feature = "transport-nowhere", feature = "quic"))]
    NowhereQuic = 17 => Udp,
    /// Trojan raw physical TCP carrying ordinary TLS for both TCP and UDP sessions.
    #[cfg(feature = "experimental-vless-raw-async")]
    TrojanRawTcp = 8 => Tcp,
    /// Explicit `VMess` native raw physical TCP.
    #[cfg(feature = "experimental-vless-raw-async")]
    VmessRawTcp = 9 => Tcp,
    /// Shadowsocks native raw physical TCP.
    #[cfg(feature = "experimental-vless-raw-async")]
    ShadowsocksRawTcp = 14 => Tcp,
    /// Classic DNS UDP.
    DnsClassicUdp = 2 => Udp,
    /// Classic or configured DNS TCP.
    DnsTcp = 3 => Tcp,
    /// DNS-over-HTTPS physical TCP.
    DohTcp = 4 => Tcp,
    /// DNS over QUIC uses its own protected UDP socket.
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    DnsQuicUdp = 12 => Udp,
}

/// Immutable set of outbound purposes covered by one policy.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PlatformNetworkCoverage {
    bits: u32,
}

impl PlatformNetworkCoverage {
    const ALL: Self = {
        let purposes = PlatformNetworkPurpose::COMPILED;
        let mut all = Self::none();
        let mut index = 0;
        while index < purposes.len() {
            all = all.with(purposes[index]);
            index += 1;
        }
        all
    };

    /// Empty coverage.
    #[must_use]
    pub const fn none() -> Self {
        Self { bits: 0 }
    }

    /// Coverage for every core physical socket purpose.
    #[must_use]
    pub const fn all() -> Self {
        Self::ALL
    }

    /// Return a copy additionally covering `purpose`.
    #[must_use]
    pub const fn with(mut self, purpose: PlatformNetworkPurpose) -> Self {
        self.bits |= purpose.bit();
        self
    }

    /// Test one exact purpose.
    #[must_use]
    pub const fn supports(self, purpose: PlatformNetworkPurpose) -> bool {
        self.bits & purpose.bit() != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_compiled_socket_purpose_has_independent_coverage() {
        let mut enabled = PlatformNetworkCoverage::none();
        for &purpose in PlatformNetworkPurpose::COMPILED {
            assert!(
                !enabled.supports(purpose),
                "{purpose:?} overlaps an earlier purpose"
            );
            enabled = enabled.with(purpose);
            let only = PlatformNetworkCoverage::none().with(purpose);
            for &other in PlatformNetworkPurpose::COMPILED {
                assert_eq!(
                    only.supports(other),
                    purpose == other,
                    "{purpose:?} / {other:?}"
                );
            }
        }
        assert_eq!(enabled, PlatformNetworkCoverage::all());
        assert_eq!(
            PlatformNetworkPurpose::FreedomTcp.socket_kind(),
            PlatformSocketKind::Tcp
        );
        assert_eq!(
            PlatformNetworkPurpose::FreedomUdp.socket_kind(),
            PlatformSocketKind::Udp
        );
    }
}
