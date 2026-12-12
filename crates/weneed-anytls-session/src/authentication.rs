// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use aws_lc_rs::digest::{SHA256, digest};

use crate::{MAX_DATA_LEN, Result, error::Error};

const DEFAULT_PADDING0_LEN_WIRE: u16 = 30;

/// The padding length used by the default `AnyTLS` scheme for packet zero.
pub const DEFAULT_PADDING0_LEN: usize = DEFAULT_PADDING0_LEN_WIRE as usize;

/// Builds `SHA256(password) || padding0.len() as u16 BE || padding0`.
///
/// # Errors
///
/// Returns [`Error::Padding0TooLong`] when `padding0` exceeds 65,535 bytes.
pub fn authentication(password: &[u8], padding0: &[u8]) -> Result<Vec<u8>> {
    if padding0.len() > MAX_DATA_LEN {
        return Err(Error::Padding0TooLong {
            len: padding0.len(),
        });
    }

    let digest = digest(&SHA256, password);
    let padding_len = u16::try_from(padding0.len()).map_err(|_| Error::Padding0TooLong {
        len: padding0.len(),
    })?;
    let mut output = Vec::with_capacity(32 + 2 + padding0.len());
    output.extend_from_slice(digest.as_ref());
    output.extend_from_slice(&padding_len.to_be_bytes());
    output.extend_from_slice(padding0);
    Ok(output)
}

/// Builds an authentication request with 30 zero padding bytes.
#[must_use]
pub fn default_authentication(password: &[u8]) -> Vec<u8> {
    let digest = digest(&SHA256, password);
    let mut output = Vec::with_capacity(32 + 2 + DEFAULT_PADDING0_LEN);
    output.extend_from_slice(digest.as_ref());
    output.extend_from_slice(&DEFAULT_PADDING0_LEN_WIRE.to_be_bytes());
    output.extend_from_slice(&[0; DEFAULT_PADDING0_LEN]);
    output
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::digest::{SHA256, digest};

    use super::*;

    #[test]
    fn authentication_matches_sha256_layout() {
        let password = b"correct horse battery staple";
        let padding = [0x5a; 17];
        let encoded = authentication(password, &padding).unwrap();

        assert_eq!(encoded.len(), 32 + 2 + padding.len());
        assert_eq!(&encoded[..32], digest(&SHA256, password).as_ref());
        assert_eq!(&encoded[32..34], &17_u16.to_be_bytes());
        assert_eq!(&encoded[34..], &padding);
    }

    #[test]
    fn default_authentication_uses_thirty_zero_bytes() {
        let encoded = default_authentication(b"password");
        assert_eq!(encoded.len(), 64);
        assert_eq!(&encoded[..32], digest(&SHA256, b"password").as_ref());
        assert_eq!(&encoded[32..34], &[0, 30]);
        assert_eq!(&encoded[34..], &[0; 30]);
        assert_eq!(encoded, authentication(b"password", &[0; 30]).unwrap());
    }

    #[test]
    fn authentication_accepts_u16_boundary_and_rejects_more() {
        let maximum = vec![0xA5; MAX_DATA_LEN];
        let encoded = authentication(b"", &maximum).unwrap();
        assert_eq!(encoded.len(), 34 + MAX_DATA_LEN);
        assert_eq!(&encoded[32..34], &[0xff, 0xff]);

        let error = authentication(b"", &vec![0; MAX_DATA_LEN + 1]).unwrap_err();
        assert_eq!(
            error,
            Error::Padding0TooLong {
                len: MAX_DATA_LEN + 1
            }
        );
    }
}
