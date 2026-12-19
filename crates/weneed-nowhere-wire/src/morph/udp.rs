// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Morph UDP 12-byte Nonce envelope codec (`Full` and `Core` 41/42-byte &
//! long/short QUIC header boundaries) and Portal Morph UDP QUIC version filter.

use std::fmt;

use crate::morph::cipher::{MorphCipherError, MorphDatagramCipher};
use crate::morph::keys::{MorphCipher, MorphGrade};
use crate::morph::prelude::{MorphPreludeError, generate_morph_nonce};

/// Outer Morph UDP Nonce length prepended to every masked QUIC UDP datagram (`12` bytes).
pub const MORPH_UDP_NONCE_LEN: usize = 12;

/// Maximum QUIC UDP payload length fully masked in `MorphGrade::Core` (`41` bytes).
pub const MORPH_UDP_CORE_FULL_MASK_MAX_LEN: usize = 41;

/// Leading masked byte count in `MorphGrade::Core` for short-header QUIC packets `> 41` B (`25`).
pub const MORPH_UDP_CORE_HEAD_MASK_LEN: usize = 25;

/// Trailing masked byte count in `MorphGrade::Core` for short-header QUIC packets `> 41` B (`16`).
pub const MORPH_UDP_CORE_TAIL_MASK_LEN: usize = 16;

/// QUIC Version 1 wire constant (`0x0000_0001`).
pub const QUIC_VERSION_1: u32 = 0x0000_0001;

/// Errors returned by Morph UDP datagram masking or unmasking.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MorphUdpError {
    /// Received wire UDP datagram has `<= 12` bytes and must be silently discarded.
    PacketTooShort,
    /// Outbound clear QUIC datagram is empty.
    EmptyPayload,
    /// Underlying CSPRNG failed while sampling a 12-byte Nonce.
    RandomFailure,
    /// Cipher stream offset overrun.
    Cipher(MorphCipherError),
}

impl fmt::Display for MorphUdpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PacketTooShort => {
                f.write_str("Morph UDP wire packet is at most 12 bytes and must be dropped")
            }
            Self::EmptyPayload => f.write_str("Morph UDP clear QUIC datagram must not be empty"),
            Self::RandomFailure => f.write_str("CSPRNG failure while sampling Morph UDP Nonce"),
            Self::Cipher(err) => fmt::Display::fmt(&err, f),
        }
    }
}

impl std::error::Error for MorphUdpError {}

impl From<MorphCipherError> for MorphUdpError {
    fn from(err: MorphCipherError) -> Self {
        Self::Cipher(err)
    }
}

impl From<MorphPreludeError> for MorphUdpError {
    fn from(_: MorphPreludeError) -> Self {
        Self::RandomFailure
    }
}

/// Lock-free per-direction Morph UDP datagram codec (`Full` or `Core`).
#[derive(Clone, Debug)]
pub struct MorphUdpCodec {
    grade: MorphGrade,
    cipher: MorphDatagramCipher,
}

impl MorphUdpCodec {
    /// Creates a directional Morph UDP codec from `grade`, `cipher`, and `dir_key`.
    #[must_use]
    pub fn new(grade: MorphGrade, cipher: MorphCipher, dir_key: &[u8; 32]) -> Self {
        Self {
            grade,
            cipher: MorphDatagramCipher::new_udp(cipher, dir_key),
        }
    }

    /// Returns the configured [`MorphGrade`].
    #[must_use]
    pub const fn grade(&self) -> MorphGrade {
        self.grade
    }

    /// Masks a clear QUIC UDP datagram payload in-place using an explicit 12-byte `nonce`
    /// (without prepending the 12-byte Nonce header).
    ///
    /// # Errors
    /// Returns [`MorphUdpError::EmptyPayload`] if `quic_payload.is_empty()`.
    pub fn mask_payload_in_place(
        &self,
        nonce: &[u8; MORPH_UDP_NONCE_LEN],
        quic_payload: &mut [u8],
    ) -> Result<(), MorphUdpError> {
        if quic_payload.is_empty() {
            return Err(MorphUdpError::EmptyPayload);
        }
        let len = quic_payload.len();
        match self.grade {
            MorphGrade::Full => {
                self.cipher.apply_keystream(nonce, 0, quic_payload)?;
            }
            MorphGrade::Core => {
                let clear_first = quic_payload[0];
                if (clear_first & 0x80) != 0 || len <= MORPH_UDP_CORE_FULL_MASK_MAX_LEN {
                    self.cipher.apply_keystream(nonce, 0, quic_payload)?;
                } else {
                    self.cipher.apply_keystream(
                        nonce,
                        0,
                        &mut quic_payload[..MORPH_UDP_CORE_HEAD_MASK_LEN],
                    )?;
                    let tail_start = len - MORPH_UDP_CORE_TAIL_MASK_LEN;
                    let tail_offset =
                        u64::try_from(tail_start).map_err(|_| MorphCipherError::StreamExhausted)?;
                    self.cipher
                        .apply_keystream(nonce, tail_offset, &mut quic_payload[tail_start..])?;
                }
            }
        }
        Ok(())
    }

    /// Prepends `nonce` (12 bytes) and appends the masked `clear_quic` payload into `out`,
    /// replacing any previous contents of `out`.
    ///
    /// # Errors
    /// Returns [`MorphUdpError::EmptyPayload`] if `clear_quic.is_empty()`.
    pub fn seal_datagram(
        &self,
        nonce: &[u8; MORPH_UDP_NONCE_LEN],
        clear_quic: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), MorphUdpError> {
        if clear_quic.is_empty() {
            return Err(MorphUdpError::EmptyPayload);
        }
        out.clear();
        out.reserve(MORPH_UDP_NONCE_LEN + clear_quic.len());
        out.extend_from_slice(nonce);
        out.extend_from_slice(clear_quic);
        self.mask_payload_in_place(nonce, &mut out[MORPH_UDP_NONCE_LEN..])
    }

    /// Samples a fresh 12-byte CSPRNG Nonce and seals `clear_quic` into `out`,
    /// returning the generated Nonce.
    ///
    /// # Errors
    /// Returns [`MorphUdpError::EmptyPayload`] or [`MorphUdpError::RandomFailure`].
    pub fn seal_datagram_random_nonce(
        &self,
        clear_quic: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<[u8; MORPH_UDP_NONCE_LEN], MorphUdpError> {
        if clear_quic.is_empty() {
            return Err(MorphUdpError::EmptyPayload);
        }
        let nonce = generate_morph_nonce()?;
        self.seal_datagram(&nonce, clear_quic, out)?;
        Ok(nonce)
    }

    /// Unmasks a received Morph UDP wire datagram in-place and returns the
    /// recovered clear QUIC datagram slice (`&mut wire_packet[12..]`).
    ///
    /// Rejects wire packets of `<= 12` bytes with [`MorphUdpError::PacketTooShort`].
    /// In `Core` mode when `L > 41`, recovers `[0..25)` first to inspect clear
    /// bit 7 before choosing whether to unmask `[25..L)` or `[L-16..L)`.
    ///
    /// # Errors
    /// Returns [`MorphUdpError::PacketTooShort`] when `wire_packet.len() <= 12`.
    pub fn open_datagram_in_place<'a>(
        &self,
        wire_packet: &'a mut [u8],
    ) -> Result<&'a mut [u8], MorphUdpError> {
        if wire_packet.len() <= MORPH_UDP_NONCE_LEN {
            return Err(MorphUdpError::PacketTooShort);
        }
        let (nonce_slice, payload) = wire_packet.split_at_mut(MORPH_UDP_NONCE_LEN);
        let mut nonce = [0u8; MORPH_UDP_NONCE_LEN];
        nonce.copy_from_slice(nonce_slice);

        let len = payload.len();
        match self.grade {
            MorphGrade::Full => {
                self.cipher.apply_keystream(&nonce, 0, payload)?;
            }
            MorphGrade::Core => {
                if len <= MORPH_UDP_CORE_FULL_MASK_MAX_LEN {
                    self.cipher.apply_keystream(&nonce, 0, payload)?;
                } else {
                    self.cipher.apply_keystream(
                        &nonce,
                        0,
                        &mut payload[..MORPH_UDP_CORE_HEAD_MASK_LEN],
                    )?;
                    let clear_first = payload[0];
                    if (clear_first & 0x80) != 0 {
                        let rem_offset = u64::try_from(MORPH_UDP_CORE_HEAD_MASK_LEN)
                            .map_err(|_| MorphCipherError::StreamExhausted)?;
                        self.cipher.apply_keystream(
                            &nonce,
                            rem_offset,
                            &mut payload[MORPH_UDP_CORE_HEAD_MASK_LEN..],
                        )?;
                    } else {
                        let tail_start = len - MORPH_UDP_CORE_TAIL_MASK_LEN;
                        let tail_offset = u64::try_from(tail_start)
                            .map_err(|_| MorphCipherError::StreamExhausted)?;
                        self.cipher.apply_keystream(
                            &nonce,
                            tail_offset,
                            &mut payload[tail_start..],
                        )?;
                    }
                }
            }
        }
        Ok(payload)
    }
}

/// Checks an unmasked QUIC UDP datagram on Portal Morph UDP ingress before
/// passing it to Quinn:
/// - Passes short headers (`first_byte & 0x80 == 0`) unconditionally.
/// - Silently rejects empty packets, incomplete long headers (`< 5` bytes),
///   Version Negotiation / version `0`, and any long-header version absent from
///   `supported_versions`.
#[must_use]
pub fn is_supported_quic_ingress_packet(unmasked: &[u8], supported_versions: &[u32]) -> bool {
    let Some(&first_byte) = unmasked.first() else {
        return false;
    };
    if (first_byte & 0x80) == 0 {
        return true;
    }
    if unmasked.len() < 5 {
        return false;
    }
    let version = u32::from_be_bytes([unmasked[1], unmasked[2], unmasked[3], unmasked[4]]);
    if version == 0 {
        return false;
    }
    supported_versions.contains(&version)
}
