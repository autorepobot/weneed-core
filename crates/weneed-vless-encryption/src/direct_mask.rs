// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use crate::{CryptoError, HeaderMasker, RECORD_HEADER_LEN};

/// Full-random's retained XOR layer after the VLESS AEAD record layer ends.
///
/// Like the fixed peer's `XorConn`, this masks only five-byte TLS record headers.
/// Fragmented headers consume the existing CTR stream once, while record bodies
/// pass through unchanged. The last VLESS record must be complete before entering
/// this state, so the retained XOR parser expects its next header at the first
/// direct byte, exactly as when the peer keeps its existing `XorConn`.
#[derive(Debug)]
pub struct DirectHeaderMasker {
    masker: HeaderMasker,
    header: [u8; RECORD_HEADER_LEN],
    header_filled: usize,
    body_remaining: usize,
}

impl DirectHeaderMasker {
    pub(crate) const fn new(masker: HeaderMasker) -> Self {
        Self {
            masker,
            header: [0; RECORD_HEADER_LEN],
            header_filled: 0,
            body_remaining: 0,
        }
    }

    /// Masks an arbitrary outbound chunk in place, preserving record boundaries.
    ///
    /// # Errors
    ///
    /// Returns an error if the CTR operation fails or its stream offset overflows.
    pub fn mask(&mut self, bytes: &mut [u8]) -> Result<(), CryptoError> {
        self.apply(bytes, false)
    }

    /// Unmasks an arbitrary inbound chunk in place, preserving record boundaries.
    ///
    /// # Errors
    ///
    /// Returns an error if the CTR operation fails or its stream offset overflows.
    pub fn unmask(&mut self, bytes: &mut [u8]) -> Result<(), CryptoError> {
        self.apply(bytes, true)
    }

    fn apply(&mut self, mut bytes: &mut [u8], inbound: bool) -> Result<(), CryptoError> {
        while !bytes.is_empty() {
            let skipped = self.body_remaining.min(bytes.len());
            self.body_remaining -= skipped;
            let Some((_, after_skip)) = bytes.split_at_mut_checked(skipped) else {
                return Err(CryptoError::InvalidInput);
            };
            bytes = after_skip;
            if bytes.is_empty() {
                break;
            }

            let length = (RECORD_HEADER_LEN - self.header_filled).min(bytes.len());
            let Some((header_bytes, remainder)) = bytes.split_at_mut_checked(length) else {
                return Err(CryptoError::InvalidInput);
            };
            let Some(saved_header) = self
                .header
                .get_mut(self.header_filled..self.header_filled + length)
            else {
                return Err(CryptoError::InvalidInput);
            };
            if inbound {
                self.masker.apply_bytes(header_bytes)?;
                saved_header.copy_from_slice(header_bytes);
            } else {
                saved_header.copy_from_slice(header_bytes);
                self.masker.apply_bytes(header_bytes)?;
            }
            self.header_filled += length;
            if self.header_filled == RECORD_HEADER_LEN {
                // Go XorConn deliberately ignores DecodeHeader's validation error:
                // a TLS application header retains its declared body length, and
                // other header types skip zero body bytes. Preserve that behavior.
                self.body_remaining = if self.header[..3] == [23, 3, 3] {
                    usize::from(u16::from_be_bytes([self.header[3], self.header[4]]))
                } else {
                    0
                };
                self.header_filled = 0;
                self.header.fill(0);
            }
            bytes = remainder;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mask_bytes_at_offset;

    #[test]
    fn direct_headers_retain_ctr_offset_and_skip_bodies_across_fragmentation() {
        let key = [0x42; 96];
        let iv = [0x31; 16];
        let mut header = [23, 3, 3, 0, 19];
        let mut masker = HeaderMasker::new(&key, &iv);
        masker.apply(&mut header).unwrap();
        masker.apply(&mut header).unwrap();
        let mut mask = masker.into_direct();

        let mut plain = Vec::new();
        for length in [19_u8, 24, 255] {
            plain.extend_from_slice(&[23, 3, 3, 0, length]);
            plain.extend(std::iter::repeat_n(length, usize::from(length)));
        }
        let mut expected = plain.clone();
        let mut offset = 10_u64;
        let mut position = 0;
        while position < plain.len() {
            expected[position..position + 5].copy_from_slice(
                &mask_bytes_at_offset(&key, &iv, offset, &plain[position..position + 5]).unwrap(),
            );
            position += 5 + usize::from(plain[position + 4]);
            offset += 5;
        }
        let mut wire = plain.clone();
        for chunk in wire.chunks_mut(2) {
            mask.mask(chunk).unwrap();
        }
        assert_eq!(wire, expected);

        let mut opener = HeaderMasker::new(&key, &iv);
        opener.apply(&mut header).unwrap();
        opener.apply(&mut header).unwrap();
        let mut unmask = opener.into_direct();
        for chunk in wire.chunks_mut(7) {
            unmask.unmask(chunk).unwrap();
        }
        assert_eq!(wire, plain);
    }

    #[test]
    fn direct_header_length_matches_fixed_peer_even_for_non_application_headers() {
        let key = [0x16; 96];
        let iv = [0x25; 16];
        let plain = [22, 3, 3, 0, 100, 23, 3, 3, 0, 2, 0xaa, 0xbb, 23, 3, 3, 0, 0];
        let mut expected = plain;
        for (offset, position) in [(0, 0), (5, 5), (10, 12)] {
            expected[position..position + 5].copy_from_slice(
                &mask_bytes_at_offset(&key, &iv, offset, &plain[position..position + 5]).unwrap(),
            );
        }
        let mut wire = plain;
        HeaderMasker::new(&key, &iv)
            .into_direct()
            .mask(&mut wire)
            .unwrap();
        assert_eq!(wire, expected);
        let mut unmask = HeaderMasker::new(&key, &iv).into_direct();
        for byte in &mut wire {
            unmask.unmask(std::slice::from_mut(byte)).unwrap();
        }
        assert_eq!(wire, plain);
    }
}
