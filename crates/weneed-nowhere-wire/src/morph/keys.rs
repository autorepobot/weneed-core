// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Morph configuration enums (`MorphGrade`, `MorphCipher`, `MorphPreludePolicy`)
//! and 6-subkey derivation from `SharedKey`.

use std::fmt;

use zeroize::Zeroizing;

use crate::auth::{SharedKey, hmac_sha256};

const MORPH_ROOT_KEY_LABEL: &[u8] = b"nowhere/nw3/morph";
const LABEL_TCP_C2S: &[u8] = b"tcp c2s\x01";
const LABEL_TCP_S2C: &[u8] = b"tcp s2c\x01";
const LABEL_UDP_C2S: &[u8] = b"udp c2s\x01";
const LABEL_UDP_S2C: &[u8] = b"udp s2c\x01";
const LABEL_TCP_PRELUDE_AUTH: &[u8] = b"tcp prelude auth\x01";
const LABEL_TCP_PRELUDE_MASK: &[u8] = b"tcp prelude mask\x01";

/// Morph carrier masking coverage policy.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum MorphGrade {
    /// Masks headers and handshake/short records while passing bulk TLS
    /// `ApplicationData` (`<= 18432` B) and middle QUIC short-header bytes unchanged.
    #[default]
    Core,
    /// Masks every carrier byte after the outer envelope.
    Full,
}

/// Morph stream/datagram keystream cipher selection.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum MorphCipher {
    /// AES-128 in big-endian 128-bit counter mode.
    #[default]
    Aes128Ctr,
    /// IETF `ChaCha20` (RFC 8439, 96-bit nonce, 32-bit block counter starting at 0).
    ChaCha20Ietf,
}

/// Sender random byte distribution policy for TCP 64-byte and UDP 12-byte Preludes.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum MorphPreludePolicy {
    /// Printable ASCII -> low7 -> full8 transition.
    #[default]
    Fade,
    /// Uniform 7-bit bytes (`0x00..=0x7f`).
    Low7,
    /// Uniform 8-bit bytes (`0x00..=0xff`).
    Full8,
}

/// Derived Morph root and six directional/prelude 32-byte subkeys.
#[derive(Clone)]
pub struct MorphKeys {
    morph_root: Zeroizing<[u8; 32]>,
    tcp_c2s: Zeroizing<[u8; 32]>,
    tcp_s2c: Zeroizing<[u8; 32]>,
    udp_c2s: Zeroizing<[u8; 32]>,
    udp_s2c: Zeroizing<[u8; 32]>,
    tcp_prelude_auth: Zeroizing<[u8; 32]>,
    tcp_prelude_mask: Zeroizing<[u8; 32]>,
}

impl MorphKeys {
    /// Derives `morph_root = HMAC-SHA256("nowhere/nw3/morph", SharedKey)` and
    /// all six `HMAC-SHA256(morph_root, label || 0x01)` subkeys.
    #[must_use]
    pub fn derive(shared_key: &SharedKey) -> Self {
        let morph_root = Zeroizing::new(hmac_sha256(
            MORPH_ROOT_KEY_LABEL,
            shared_key.as_ascii_bytes(),
        ));
        let tcp_c2s = Zeroizing::new(hmac_sha256(&*morph_root, LABEL_TCP_C2S));
        let tcp_s2c = Zeroizing::new(hmac_sha256(&*morph_root, LABEL_TCP_S2C));
        let udp_c2s = Zeroizing::new(hmac_sha256(&*morph_root, LABEL_UDP_C2S));
        let udp_s2c = Zeroizing::new(hmac_sha256(&*morph_root, LABEL_UDP_S2C));
        let tcp_prelude_auth = Zeroizing::new(hmac_sha256(&*morph_root, LABEL_TCP_PRELUDE_AUTH));
        let tcp_prelude_mask = Zeroizing::new(hmac_sha256(&*morph_root, LABEL_TCP_PRELUDE_MASK));
        Self {
            morph_root,
            tcp_c2s,
            tcp_s2c,
            udp_c2s,
            udp_s2c,
            tcp_prelude_auth,
            tcp_prelude_mask,
        }
    }

    /// Returns `morph_root = HMAC-SHA256("nowhere/nw3/morph", SharedKey)`.
    #[must_use]
    pub fn morph_root(&self) -> &[u8; 32] {
        &self.morph_root
    }

    /// Client-to-server TLS stream masking key (`tcp c2s`).
    #[must_use]
    pub fn tcp_c2s(&self) -> &[u8; 32] {
        &self.tcp_c2s
    }

    /// Server-to-client TLS stream masking key (`tcp s2c`).
    #[must_use]
    pub fn tcp_s2c(&self) -> &[u8; 32] {
        &self.tcp_s2c
    }

    /// Client-to-server QUIC datagram masking key (`udp c2s`).
    #[must_use]
    pub fn udp_c2s(&self) -> &[u8; 32] {
        &self.udp_c2s
    }

    /// Server-to-client QUIC datagram masking key (`udp s2c`).
    #[must_use]
    pub fn udp_s2c(&self) -> &[u8; 32] {
        &self.udp_s2c
    }

    /// TCP Prelude 14-byte authentication tag key (`tcp prelude auth`).
    #[must_use]
    pub fn tcp_prelude_auth(&self) -> &[u8; 32] {
        &self.tcp_prelude_auth
    }

    /// TCP Prelude 28-byte payload mask key (`tcp prelude mask`).
    #[must_use]
    pub fn tcp_prelude_mask(&self) -> &[u8; 32] {
        &self.tcp_prelude_mask
    }
}

impl fmt::Debug for MorphKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MorphKeys([REDACTED])")
    }
}
