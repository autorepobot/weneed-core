// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use crate::VmessError;

/// Magic domain sent in `VMess` `Command::Udp` request headers for `packetAddr` multi-destination UDP.
pub const PACKET_ADDR_MAGIC_DOMAIN: &str = "sp.packet-addr.v2fly.arpa";

/// `VMess` target address encoded in the authenticated instruction header.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Address {
    Ipv4(Ipv4Addr),
    Domain(String),
    Ipv6(Ipv6Addr),
}

/// Target of one `VMess` TCP or UDP command.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Destination {
    pub address: Address,
    pub port: u16,
}

impl Destination {
    #[must_use]
    pub const fn new(address: Address, port: u16) -> Self {
        Self { address, port }
    }

    pub(crate) fn encode(&self, output: &mut Vec<u8>) -> Result<(), VmessError> {
        output.extend_from_slice(&self.port.to_be_bytes());
        match &self.address {
            Address::Ipv4(address) => {
                output.push(0x01);
                output.extend_from_slice(&address.octets());
            }
            Address::Domain(domain) => {
                let bytes = domain.as_bytes();
                if bytes.is_empty()
                    || bytes.len() > 255
                    || !bytes.iter().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_')
                    })
                {
                    return Err(VmessError::InvalidDomain);
                }
                output.push(0x02);
                output.push(u8::try_from(bytes.len()).map_err(|_| VmessError::InvalidDomain)?);
                output.extend_from_slice(bytes);
            }
            Address::Ipv6(address) => {
                output.push(0x03);
                output.extend_from_slice(&address.octets());
            }
        }
        Ok(())
    }

    /// Decodes one port-first `[port_be(2), atyp(1), addr...]` destination from `input`,
    /// returning `(Destination, bytes_consumed)`.
    ///
    /// Wire `0x02` strings that parse as IP literals are normalized into `Address::Ipv4` or
    /// `Address::Ipv6` so IP routing and `inboundTargetType` rules cannot be bypassed.
    ///
    /// # Errors
    /// Returns `InvalidAddress`, `InvalidDomain`, or `InvalidHeader` if malformed or truncated.
    pub fn decode(input: &[u8]) -> Result<(Self, usize), VmessError> {
        let Some((&[p0, p1, atyp], rest)) = input.split_first_chunk::<3>() else {
            return Err(VmessError::InvalidHeader);
        };
        let port = u16::from_be_bytes([p0, p1]);
        match atyp {
            0x01 => {
                let Some(&[a, b, c, d]) = rest.first_chunk::<4>() else {
                    return Err(VmessError::InvalidHeader);
                };
                let ip = Ipv4Addr::new(a, b, c, d);
                Ok((Self::new(Address::Ipv4(ip), port), 7))
            }
            0x02 => {
                let Some((&len_byte, domain_rest)) = rest.split_first() else {
                    return Err(VmessError::InvalidHeader);
                };
                let len = usize::from(len_byte);
                let Some(domain_bytes) = (len > 0).then(|| domain_rest.get(..len)).flatten() else {
                    return Err(VmessError::InvalidDomain);
                };
                let raw = std::str::from_utf8(domain_bytes).map_err(|_| VmessError::InvalidDomain)?;
                if let Ok(ip) = raw.parse::<IpAddr>() {
                    let address = match ip.to_canonical() {
                        IpAddr::V4(v4) => Address::Ipv4(v4),
                        IpAddr::V6(v6) => Address::Ipv6(v6),
                    };
                    return Ok((Self::new(address, port), 4 + len));
                }
                if !raw
                    .as_bytes()
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'))
                {
                    return Err(VmessError::InvalidDomain);
                }
                Ok((Self::new(Address::Domain(raw.to_owned()), port), 4 + len))
            }
            0x03 => {
                let Some(&octets) = rest.first_chunk::<16>() else {
                    return Err(VmessError::InvalidHeader);
                };
                let ip = Ipv6Addr::from(octets);
                Ok((Self::new(Address::Ipv6(ip), port), 19))
            }
            _ => Err(VmessError::InvalidAddress),
        }
    }
}

/// Returns `true` when `dest` selects V2Fly/sing `packetAddr` multi-destination UDP framing.
#[must_use]
pub fn is_packet_addr_destination(dest: &Destination) -> bool {
    matches!(&dest.address, Address::Domain(domain) if domain.eq_ignore_ascii_case(PACKET_ADDR_MAGIC_DOMAIN))
}

/// Encodes one `packetAddr` inner UDP datagram:
/// `[0x01, ipv4(4), port_be(2), payload]` or `[0x02, ipv6(16), port_be(2), payload]`.
///
/// # Errors
/// Returns `InvalidPacketAddr` only if `addr` is IPv4-mapped IPv6 normalized ambiguously (never
/// fails for valid `SocketAddr` inputs).
#[must_use]
pub fn encode_packet_addr(addr: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 16 + 2 + payload.len());
    match addr {
        SocketAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            out.push(0x02);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

/// Decodes one `packetAddr` inner UDP datagram, returning `(target_ip_port, udp_payload)`.
/// Note that `packetAddr` uses address-first layout and `0x02` for IPv6 (no FQDN allowed).
///
/// # Errors
/// Returns `InvalidPacketAddr` for unsupported address families or truncated headers.
pub fn decode_packet_addr(chunk: &[u8]) -> Result<(SocketAddr, &[u8]), VmessError> {
    let Some((&family, rest)) = chunk.split_first() else {
        return Err(VmessError::InvalidPacketAddr);
    };
    match family {
        0x01 => {
            let Some((&[a, b, c, d, p0, p1], payload)) = rest.split_first_chunk::<6>() else {
                return Err(VmessError::InvalidPacketAddr);
            };
            let ip = Ipv4Addr::new(a, b, c, d);
            let port = u16::from_be_bytes([p0, p1]);
            Ok((SocketAddr::V4(SocketAddrV4::new(ip, port)), payload))
        }
        0x02 => {
            let Some((&octets, after_ip)) = rest.split_first_chunk::<16>() else {
                return Err(VmessError::InvalidPacketAddr);
            };
            let Some((&[p0, p1], payload)) = after_ip.split_first_chunk::<2>() else {
                return Err(VmessError::InvalidPacketAddr);
            };
            let port = u16::from_be_bytes([p0, p1]);
            Ok((
                SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(octets), port, 0, 0)),
                payload,
            ))
        }
        _ => Err(VmessError::InvalidPacketAddr),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destination_is_port_first_then_address() {
        let destination = Destination::new(Address::Domain("example.com".to_owned()), 443);
        let mut output = Vec::new();
        destination.encode(&mut output).unwrap();
        assert_eq!(
            output,
            [&[0x01, 0xbb, 0x02, 11][..], b"example.com"].concat()
        );
        let (decoded, consumed) = Destination::decode(&output).unwrap();
        assert_eq!(consumed, output.len());
        assert_eq!(decoded, destination);
    }

    #[test]
    fn destination_decode_normalizes_wire_domain_ip_literals() {
        let raw = [&[0x00, 0x35, 0x02, 7][..], b"1.1.1.1"].concat();
        let (decoded, consumed) = Destination::decode(&raw).unwrap();
        assert_eq!(consumed, raw.len());
        assert_eq!(
            decoded,
            Destination::new(Address::Ipv4(Ipv4Addr::new(1, 1, 1, 1)), 53)
        );
    }

    #[test]
    fn invalid_or_oversized_domain_is_rejected() {
        for domain in ["", "bad/domain", &"a".repeat(256)] {
            let destination = Destination::new(Address::Domain(domain.to_owned()), 53);
            assert_eq!(
                destination.encode(&mut Vec::new()),
                Err(VmessError::InvalidDomain)
            );
        }
    }

    #[test]
    fn packet_addr_round_trip_v4_and_v6() {
        let v4: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let wire4 = encode_packet_addr(v4, b"dns-v4");
        assert_eq!(wire4[0], 0x01);
        assert_eq!(&wire4[1..5], &[8, 8, 8, 8]);
        assert_eq!(&wire4[5..7], &53u16.to_be_bytes());
        assert_eq!(decode_packet_addr(&wire4).unwrap(), (v4, &b"dns-v4"[..]));

        let v6: SocketAddr = "[2001:4860:4860::8888]:443".parse().unwrap();
        let wire6 = encode_packet_addr(v6, b"dns-v6");
        assert_eq!(wire6[0], 0x02);
        assert_eq!(decode_packet_addr(&wire6).unwrap(), (v6, &b"dns-v6"[..]));

        assert_eq!(
            decode_packet_addr(&[0x03, 1, 2, 3]),
            Err(VmessError::InvalidPacketAddr)
        );
    }
}
