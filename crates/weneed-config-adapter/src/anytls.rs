// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::time::Duration;

use zeroize::Zeroizing;

use crate::AddressPlan;

/// Validated `AnyTLS` client endpoint and session-reuse policy.
///
/// Transport security is deliberately kept in the outbound's `streamSettings`
/// plan. The password is zeroized on drop and redacted from debug output.
pub struct AnyTlsOutboundPlan {
    address: AddressPlan,
    port: u16,
    password: Zeroizing<String>,
    idle_session_check_interval: Duration,
    idle_session_timeout: Duration,
    min_idle_session: usize,
    native: Option<crate::native::NativeAnyTlsOutboundPlan>,
}

impl AnyTlsOutboundPlan {
    #[must_use]
    pub fn from_native(native: crate::native::NativeAnyTlsOutboundPlan) -> Self {
        let (address, port) = match native.tcp_endpoint() {
            Some((addr, port)) => (addr.clone(), port),
            None => (
                AddressPlan::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
                0,
            ),
        };
        Self {
            address,
            port,
            password: Zeroizing::new(native.password().to_owned()),
            idle_session_check_interval: Duration::from_secs(
                native.session_pool().check_interval_secs,
            ),
            idle_session_timeout: Duration::from_secs(native.session_pool().idle_timeout_secs),
            min_idle_session: native.session_pool().min_idle_sessions,
            native: Some(native),
        }
    }

    #[must_use]
    pub const fn native(&self) -> Option<&crate::native::NativeAnyTlsOutboundPlan> {
        self.native.as_ref()
    }

    #[must_use]
    pub const fn tcp_relay(&self) -> bool {
        match &self.native {
            Some(native) => native.tcp_relay(),
            None => true,
        }
    }

    #[must_use]
    pub const fn udp_relay(&self) -> bool {
        match &self.native {
            Some(native) => native.udp_relay(),
            None => false,
        }
    }

    #[must_use]
    pub const fn udp_association_mode(&self) -> crate::UdpAssociationMode {
        match &self.native {
            Some(native) => native.udp_association_mode(),
            None => crate::UdpAssociationMode::Auto,
        }
    }

    #[must_use]
    pub fn unix_path(&self) -> Option<&str> {
        self.native.as_ref().and_then(|n| n.unix_path())
    }

    #[must_use]
    pub fn is_unix(&self) -> bool {
        self.unix_path().is_some()
    }

    #[must_use]
    pub const fn discovery(&self) -> Option<&crate::ServerDiscoveryPlan> {
        match &self.native {
            Some(native) => native.discovery(),
            None => None,
        }
    }

    #[must_use]
    pub const fn address(&self) -> &AddressPlan {
        &self.address
    }

    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    #[must_use]
    pub fn password(&self) -> &str {
        &self.password
    }

    #[must_use]
    pub const fn idle_session_check_interval(&self) -> Duration {
        self.idle_session_check_interval
    }

    #[must_use]
    pub const fn idle_session_timeout(&self) -> Duration {
        self.idle_session_timeout
    }

    #[must_use]
    pub const fn min_idle_session(&self) -> usize {
        self.min_idle_session
    }
}

impl fmt::Debug for AnyTlsOutboundPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AnyTlsOutboundPlan")
            .field("address", &self.address)
            .field("port", &self.port)
            .field("password", &"[redacted]")
            .field(
                "idle_session_check_interval",
                &self.idle_session_check_interval,
            )
            .field("idle_session_timeout", &self.idle_session_timeout)
            .field("min_idle_session", &self.min_idle_session)
            .finish_non_exhaustive()
    }
}
