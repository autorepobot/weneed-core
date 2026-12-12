// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;

use zeroize::Zeroizing;

use crate::AddressPlan;

const AUTHENTICATION_HASH_LEN: usize = 56;

/// Validated Trojan outbound endpoint and account.
///
/// The authentication hash is the lower-case hexadecimal SHA-224 digest of the
/// password, exactly as sent in the Trojan request header. Both secrets are
/// zeroized on drop and redacted from `Debug` output.
pub struct TrojanOutboundPlan {
    address: AddressPlan,
    port: u16,
    password: Zeroizing<String>,
    authentication_hash: Zeroizing<[u8; AUTHENTICATION_HASH_LEN]>,
    level: u32,
    email: String,
    native: Option<crate::native::NativeTrojanOutboundPlan>,
}

impl TrojanOutboundPlan {
    #[must_use]
    pub fn from_native(native: crate::native::NativeTrojanOutboundPlan) -> Self {
        let (address, port) = match native.tcp_endpoint() {
            Some((addr, port)) => (addr.clone(), port),
            None => (
                AddressPlan::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
                0,
            ),
        };
        let password = Zeroizing::new(native.password().to_owned());
        let authentication_hash = Zeroizing::new(*native.password_sha224_hex());
        Self {
            address,
            port,
            password,
            authentication_hash,
            level: 0,
            email: String::new(),
            native: Some(native),
        }
    }

    #[must_use]
    pub const fn native(&self) -> Option<&crate::native::NativeTrojanOutboundPlan> {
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
            None => true,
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

    /// Returns the 56 ASCII bytes of the lower-case hexadecimal SHA-224 digest.
    #[must_use]
    pub fn authentication_hash(&self) -> &[u8; AUTHENTICATION_HASH_LEN] {
        &self.authentication_hash
    }

    #[must_use]
    pub const fn level(&self) -> u32 {
        self.level
    }

    #[must_use]
    pub fn email(&self) -> &str {
        &self.email
    }
}

impl fmt::Debug for TrojanOutboundPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TrojanOutboundPlan")
            .field("address", &self.address)
            .field("port", &self.port)
            .field("password", &"[redacted]")
            .field("authentication_hash", &"[redacted]")
            .field("level", &self.level)
            .field(
                "email",
                &if self.email.is_empty() {
                    "[empty]"
                } else {
                    "[redacted]"
                },
            )
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use crate::sha224::hex_digest;

    const ABC_SHA224: &[u8; 56] = b"23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7";

    #[test]
    fn sha224_covers_empty_multi_block_and_standard_vectors() {
        assert_eq!(
            hex_digest(b""),
            *b"d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f"
        );
        assert_eq!(hex_digest(b"abc"), *ABC_SHA224);
        assert_eq!(
            hex_digest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            *b"75388b16512776cc5dba5da1fd890150b0c6455cb4f58b1952522525"
        );
        assert_eq!(
            hex_digest(b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"),
            *b"c97ca9a559850ce97a04a96def6d99a9e0e0e2ab14e6b8df265fc0b3"
        );
    }
}
