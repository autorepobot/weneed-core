// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use crate::{Error, Result};

/// Wire target domain indicating a `sing-uot` v1 multi-destination UDP tunnel (`port == 0`).
pub const UOT_V1_MAGIC_DOMAIN: &str = "sp.udp-over-tcp.arpa";
/// Wire target domain indicating a `sing-uot` v2 UDP tunnel (`port == 0`).
pub const UOT_V2_MAGIC_DOMAIN: &str = "sp.v2.udp-over-tcp.arpa";

/// A SOCKS address without the SOCKS VER/CMD/RSV fields.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum TargetAddress {
    Ipv4 { address: [u8; 4], port: u16 },
    Ipv6 { address: [u8; 16], port: u16 },
    Domain { name: String, port: u16 },
}

impl TargetAddress {
    /// Creates a `sing-uot` v1 magic target (`sp.udp-over-tcp.arpa:0`).
    #[must_use]
    pub fn uot_v1() -> Self {
        Self::Domain {
            name: UOT_V1_MAGIC_DOMAIN.to_owned(),
            port: 0,
        }
    }

    /// Creates a `sing-uot` v2 magic target (`sp.v2.udp-over-tcp.arpa:0`).
    #[must_use]
    pub fn uot_v2() -> Self {
        Self::Domain {
            name: UOT_V2_MAGIC_DOMAIN.to_owned(),
            port: 0,
        }
    }

    /// Reports whether this target matches the `sing-uot` v1 magic domain.
    #[must_use]
    pub fn is_uot_v1(&self) -> bool {
        matches!(
            self,
            Self::Domain { name, .. }
                if name.trim_end_matches('.').eq_ignore_ascii_case(UOT_V1_MAGIC_DOMAIN)
        )
    }

    /// Reports whether this target matches the `sing-uot` v2 magic domain.
    #[must_use]
    pub fn is_uot_v2(&self) -> bool {
        matches!(
            self,
            Self::Domain { name, .. }
                if name.trim_end_matches('.').eq_ignore_ascii_case(UOT_V2_MAGIC_DOMAIN)
        )
    }

    /// Creates a validated domain target.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidDomain`] if the name is not a nonempty ASCII
    /// hostname with valid labels and a one-byte SOCKS length.
    pub fn domain(name: impl Into<String>, port: u16) -> Result<Self> {
        let name = name.into();
        validate_domain(&name)?;
        Ok(Self::Domain { name, port })
    }

    /// Encodes ATYP, address, and big-endian port.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidDomain`] for an invalid domain variant.
    pub fn encode(&self) -> Result<Vec<u8>> {
        match self {
            Self::Ipv4 { address, port } => {
                let mut output = Vec::with_capacity(7);
                output.push(1);
                output.extend_from_slice(address);
                output.extend_from_slice(&port.to_be_bytes());
                Ok(output)
            }
            Self::Ipv6 { address, port } => {
                let mut output = Vec::with_capacity(19);
                output.push(4);
                output.extend_from_slice(address);
                output.extend_from_slice(&port.to_be_bytes());
                Ok(output)
            }
            Self::Domain { name, port } => {
                validate_domain(name)?;
                let name_len = u8::try_from(name.len()).map_err(|_| Error::InvalidDomain {
                    reason: "encoded name exceeds 255 bytes",
                })?;
                let mut output = Vec::with_capacity(1 + 1 + name.len() + 2);
                output.push(3);
                output.push(name_len);
                output.extend_from_slice(name.as_bytes());
                output.extend_from_slice(&port.to_be_bytes());
                Ok(output)
            }
        }
    }

    /// Decodes exactly one address and rejects trailing bytes.
    ///
    /// # Errors
    ///
    /// Returns an error for truncation, unknown ATYP, invalid domains, or
    /// trailing data. Use [`TargetAddress::decode_prefix`] for a followed value.
    pub fn decode(input: &[u8]) -> Result<Self> {
        let (address, consumed) = Self::decode_prefix(input)?;
        if consumed != input.len() {
            return Err(Error::TrailingAddressData {
                trailing: input.len() - consumed,
            });
        }
        Ok(address)
    }

    /// Decodes one address and returns it with the number of consumed bytes.
    ///
    /// # Errors
    ///
    /// Returns an error for truncation, unknown ATYP, or an invalid domain.
    pub fn decode_prefix(input: &[u8]) -> Result<(Self, usize)> {
        let Some((&atyp, rest)) = input.split_first() else {
            return Err(Error::TruncatedAddress {
                needed: 1,
                actual: 0,
            });
        };
        match atyp {
            1 => {
                let Some(&[a, b, c, d, p0, p1]) = rest.first_chunk::<6>() else {
                    return Err(Error::TruncatedAddress {
                        needed: 7,
                        actual: input.len(),
                    });
                };
                Ok((
                    Self::Ipv4 {
                        address: [a, b, c, d],
                        port: u16::from_be_bytes([p0, p1]),
                    },
                    7,
                ))
            }
            4 => {
                let Some((&address, after_ip)) = rest.split_first_chunk::<16>() else {
                    return Err(Error::TruncatedAddress {
                        needed: 19,
                        actual: input.len(),
                    });
                };
                let Some(&[p0, p1]) = after_ip.first_chunk::<2>() else {
                    return Err(Error::TruncatedAddress {
                        needed: 19,
                        actual: input.len(),
                    });
                };
                Ok((
                    Self::Ipv6 {
                        address,
                        port: u16::from_be_bytes([p0, p1]),
                    },
                    19,
                ))
            }
            3 => {
                let Some((&len_byte, after_len)) = rest.split_first() else {
                    return Err(Error::TruncatedAddress {
                        needed: 2,
                        actual: input.len(),
                    });
                };
                let domain_len = usize::from(len_byte);
                let total = 1 + 1 + domain_len + 2;
                let Some((domain_bytes, after_domain)) = after_len.split_at_checked(domain_len)
                else {
                    return Err(Error::TruncatedAddress {
                        needed: total,
                        actual: input.len(),
                    });
                };
                let Some(&port_bytes) = after_domain.first_chunk::<2>() else {
                    return Err(Error::TruncatedAddress {
                        needed: total,
                        actual: input.len(),
                    });
                };
                let name = std::str::from_utf8(domain_bytes)
                    .map_err(|_| Error::InvalidUtf8 {
                        context: "SOCKS domain",
                    })?
                    .to_owned();
                validate_domain(&name)?;
                Ok((
                    Self::Domain {
                        name,
                        port: u16::from_be_bytes(port_bytes),
                    },
                    total,
                ))
            }
            other => Err(Error::InvalidAddressType(other)),
        }
    }
}

fn validate_domain(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(Error::InvalidDomain {
            reason: "name is empty",
        });
    }
    if name.len() > u8::MAX as usize {
        return Err(Error::InvalidDomain {
            reason: "encoded name exceeds 255 bytes",
        });
    }
    if !name.is_ascii() {
        return Err(Error::InvalidDomain {
            reason: "name must contain ASCII letters, digits, dots, and hyphens only",
        });
    }

    let absolute_name = name.strip_suffix('.').unwrap_or(name);
    if absolute_name.is_empty() {
        return Err(Error::InvalidDomain {
            reason: "the DNS root alone is not a proxy target",
        });
    }
    for label in absolute_name.split('.') {
        if label.is_empty() {
            return Err(Error::InvalidDomain {
                reason: "name contains an empty label",
            });
        }
        if label.len() > 63 {
            return Err(Error::InvalidDomain {
                reason: "a label exceeds 63 bytes",
            });
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(Error::InvalidDomain {
                reason: "a label starts or ends with a hyphen",
            });
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(Error::InvalidDomain {
                reason: "name contains a character outside letters, digits, dots, and hyphens",
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_matches_socks_wire_format() {
        let target = TargetAddress::Ipv4 {
            address: [192, 0, 2, 1],
            port: 443,
        };
        assert_eq!(target.encode().unwrap(), [1, 192, 0, 2, 1, 0x01, 0xbb]);
        assert_eq!(TargetAddress::decode(&target.encode().unwrap()), Ok(target));
    }

    #[test]
    fn ipv6_matches_socks_wire_format() {
        let address = [0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6];
        let target = TargetAddress::Ipv6 {
            address,
            port: 0xabcd,
        };
        let encoded = target.encode().unwrap();
        assert_eq!(encoded.len(), 19);
        assert_eq!(encoded[0], 4);
        assert_eq!(&encoded[1..17], &address);
        assert_eq!(&encoded[17..], &[0xab, 0xcd]);
        assert_eq!(TargetAddress::decode(&encoded), Ok(target));
    }

    #[test]
    fn domain_matches_socks_wire_format() {
        let target = TargetAddress::domain("sp.v2.udp-over-tcp.arpa", 53).unwrap();
        let encoded = target.encode().unwrap();
        assert_eq!(encoded[0], 3);
        assert_eq!(encoded[1], 23);
        assert_eq!(&encoded[2..25], b"sp.v2.udp-over-tcp.arpa");
        assert_eq!(&encoded[25..], &[0, 53]);
        assert_eq!(TargetAddress::decode(&encoded), Ok(target));
    }

    #[test]
    fn prefix_decoder_preserves_following_data() {
        let mut encoded = TargetAddress::domain("example.com", 80)
            .unwrap()
            .encode()
            .unwrap();
        encoded.extend_from_slice(b"payload");
        let (target, consumed) = TargetAddress::decode_prefix(&encoded).unwrap();
        assert_eq!(target, TargetAddress::domain("example.com", 80).unwrap());
        assert_eq!(&encoded[consumed..], b"payload");
        assert_eq!(
            TargetAddress::decode(&encoded),
            Err(Error::TrailingAddressData { trailing: 7 })
        );
    }

    #[test]
    fn domain_validation_is_strict() {
        let invalid = [
            "",
            ".",
            ".example.com",
            "example.com..",
            "example..com",
            "-example.com",
            "example-.com",
            "under_score.example",
            "exa mple.com",
            "例子.example",
        ];
        for name in invalid {
            assert!(
                matches!(
                    TargetAddress::domain(name, 80),
                    Err(Error::InvalidDomain { .. })
                ),
                "{name}"
            );
        }
        assert!(TargetAddress::domain(format!("{}.com", "a".repeat(64)), 80).is_err());
        assert!(TargetAddress::domain("a".repeat(256), 80).is_err());
        let absolute = TargetAddress::domain("example.com.", 443).unwrap();
        assert_eq!(
            TargetAddress::decode(&absolute.encode().unwrap()),
            Ok(absolute)
        );

        let longest = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(63),
        ]
        .join(".");
        assert_eq!(longest.len(), 255);
        assert_eq!(
            TargetAddress::domain(longest, 80)
                .unwrap()
                .encode()
                .unwrap()[1],
            255
        );
    }

    #[test]
    fn decoder_rejects_every_truncation_and_unknown_type() {
        let encoded = TargetAddress::domain("example.com", 80)
            .unwrap()
            .encode()
            .unwrap();
        for len in 0..encoded.len() {
            assert!(
                matches!(
                    TargetAddress::decode(&encoded[..len]),
                    Err(Error::TruncatedAddress { .. }
                        | Error::TrailingAddressData { .. }
                        | Error::InvalidDomain { .. })
                ),
                "len={len}"
            );
        }
        assert_eq!(
            TargetAddress::decode(&[2, 0, 0]),
            Err(Error::InvalidAddressType(2))
        );
        assert!(matches!(
            TargetAddress::decode(&[3, 1, 0xff, 0, 80]),
            Err(Error::InvalidUtf8 { .. })
        ));
    }

    #[test]
    fn uot_magic_domains_round_trip_with_port_zero() {
        let v2 = TargetAddress::uot_v2();
        let v1 = TargetAddress::uot_v1();
        assert!(v2.is_uot_v2() && !v2.is_uot_v1());
        assert!(v1.is_uot_v1() && !v1.is_uot_v2());
        assert_eq!(TargetAddress::decode(&v2.encode().unwrap()), Ok(v2));
        assert_eq!(TargetAddress::decode(&v1.encode().unwrap()), Ok(v1));
    }
}
