#![allow(clippy::doc_markdown, reason = "VMess is the canonical protocol name")]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


use std::fmt;

use crate::AddressPlan;

/// VMess AEAD cipher selected for one outbound account.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum VmessSecurity {
    /// Select the cipher using Xray's normal AEAD default behavior.
    #[default]
    Auto,
    /// AES-128-GCM AEAD.
    Aes128Gcm,
    /// ChaCha20-Poly1305 AEAD.
    ChaCha20Poly1305,
}

/// One validated outbound VMess account.
pub struct VmessOutboundUserPlan {
    id: [u8; 16],
    security: VmessSecurity,
    email: String,
    level: u32,
}

impl VmessOutboundUserPlan {
    #[must_use]
    pub const fn id(&self) -> [u8; 16] {
        self.id
    }

    #[must_use]
    pub const fn security(&self) -> VmessSecurity {
        self.security
    }

    #[must_use]
    pub fn email(&self) -> &str {
        &self.email
    }

    #[must_use]
    pub const fn level(&self) -> u32 {
        self.level
    }
}

impl fmt::Debug for VmessOutboundUserPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VmessOutboundUserPlan")
            .field("id", &"[redacted]")
            .field("security", &self.security)
            .field(
                "email",
                &if self.email.is_empty() {
                    "[empty]"
                } else {
                    "[redacted]"
                },
            )
            .field("level", &self.level)
            .finish()
    }
}

/// Validated VMess AEAD outbound endpoint and account.
#[derive(Debug)]
pub struct VmessOutboundPlan {
    address: AddressPlan,
    port: u16,
    user: VmessOutboundUserPlan,
    native: Option<crate::native::NativeVmessOutboundPlan>,
}

impl VmessOutboundPlan {
    #[must_use]
    pub(crate) fn from_native(native: crate::native::NativeVmessOutboundPlan) -> Self {
        let user = VmessOutboundUserPlan {
            id: native.uuid(),
            security: native.cipher().to_legacy_security(),
            email: String::new(),
            level: 0,
        };
        Self {
            address: native.address().clone(),
            port: native.port(),
            user,
            native: Some(native),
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
    pub const fn user(&self) -> &VmessOutboundUserPlan {
        &self.user
    }

    /// Returns native JSON VMess outbound plan when constructed from native config.
    #[must_use]
    pub const fn native(&self) -> Option<&crate::native::NativeVmessOutboundPlan> {
        self.native.as_ref()
    }

    /// Reports whether this outbound supports TCP relay (`L10-05`).
    #[must_use]
    pub const fn tcp_relay(&self) -> bool {
        match &self.native {
            Some(native) => native.tcp_relay(),
            None => true,
        }
    }

    /// Reports whether this outbound supports UDP relay (`L10-05`).
    #[must_use]
    pub const fn udp_relay(&self) -> bool {
        match &self.native {
            Some(native) => native.udp_relay(),
            None => true,
        }
    }

    /// Returns the configured node-level UDP association isolation mode.
    #[must_use]
    pub const fn udp_association_mode(&self) -> crate::UdpAssociationMode {
        match &self.native {
            Some(native) => native.udp_association_mode(),
            None => crate::UdpAssociationMode::Auto,
        }
    }

    /// Reports whether this outbound connects to a Unix domain socket.
    #[must_use]
    pub const fn is_unix(&self) -> bool {
        matches!(&self.native, Some(native) if native.is_unix())
    }

    /// Returns the Unix domain socket path when configured with `server.unixPath`.
    #[must_use]
    pub fn unix_path(&self) -> Option<&str> {
        self.native
            .as_ref()
            .and_then(crate::native::NativeVmessOutboundPlan::unix_path)
    }

    /// Returns optional `server.discovery` settings.
    #[must_use]
    pub const fn discovery(&self) -> Option<&crate::ServerDiscoveryPlan> {
        match &self.native {
            Some(native) => native.discovery(),
            None => None,
        }
    }

    /// Returns TCP/UDP `(address, port)` unless this outbound dials a Unix domain socket.
    #[must_use]
    pub const fn native_tcp_endpoint(&self) -> Option<(&AddressPlan, u16)> {
        if self.is_unix() {
            None
        } else {
            Some((&self.address, self.port))
        }
    }

    /// Returns configured physical dial sources (default when legacy).
    #[must_use]
    pub const fn dial_sources(&self) -> crate::DirectDialSources {
        match &self.native {
            Some(native) => native.dial_sources(),
            None => crate::DirectDialSources {
                ipv4: None,
                ipv6: None,
            },
        }
    }
}
