// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr as _;

use crate::WireError;
use crate::addons::{self, HeaderAddons, MAX_ADDONS_LEN};

const VERSION: u8 = 0;
const ADDRESS_IPV4: u8 = 1;
const ADDRESS_DOMAIN: u8 = 2;
const ADDRESS_IPV6: u8 = 3;
const MAX_DOMAIN_LEN: usize = u8::MAX as usize;

/// Maximum encoded VLESS v0 request header, including the largest addons/domain.
pub const MAX_REQUEST_HEADER_BYTES: usize =
    1 + 16 + 1 + MAX_ADDONS_LEN + 1 + 2 + 1 + 1 + MAX_DOMAIN_LEN;

/// VLESS request command byte.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Command {
    /// Stream destination.
    Tcp = 1,
    /// Packet destination.
    Udp = 2,
    /// Mux control stream; no destination bytes follow.
    Mux = 3,
    /// Reverse control stream; no destination bytes follow.
    Reverse = 4,
}

impl TryFrom<u8> for Command {
    type Error = WireError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Tcp),
            2 => Ok(Self::Udp),
            3 => Ok(Self::Mux),
            4 => Ok(Self::Reverse),
            _ => Err(WireError::InvalidCommand(value)),
        }
    }
}

/// Address encoded after a VLESS TCP or UDP port.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Address {
    /// Four-byte IPv4 address.
    Ipv4(Ipv4Addr),
    /// One-byte-length ASCII domain accepted by the VLESS wire decoder.
    Domain(String),
    /// Sixteen-byte IPv6 address.
    Ipv6(Ipv6Addr),
}

/// TCP or UDP destination carried by a VLESS request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Destination {
    /// Network-order port.
    pub port: u16,
    /// Destination address.
    pub address: Address,
}

/// Typed VLESS v0 request header.
#[derive(Clone, Eq, PartialEq)]
pub struct RequestHeader {
    /// Opaque 16-byte user identifier. Validation belongs to the account layer.
    pub user_id: [u8; 16],
    /// Request command.
    pub command: Command,
    /// Present only for TCP and UDP.
    pub destination: Option<Destination>,
    /// Header addons decoded independently from payload processing.
    pub addons: HeaderAddons,
}

impl fmt::Debug for RequestHeader {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RequestHeader")
            .field("user_id", &"[redacted]")
            .field("command", &self.command)
            .field("destination", &self.destination)
            .field("addons", &self.addons)
            .finish()
    }
}

/// Encodes one complete VLESS v0 request header.
///
/// # Errors
///
/// Returns an error for an inconsistent command/destination, invalid address,
/// oversized bounded field, allocation failure, or stream write failure.
pub fn encode_request<W: Write>(writer: &mut W, request: &RequestHeader) -> Result<(), WireError> {
    let encoded_addons = addons::encode(&request.addons)?;
    let destination_len = match (request.command, request.destination.as_ref()) {
        (Command::Tcp | Command::Udp, Some(destination)) => encoded_destination_len(destination)?,
        (Command::Tcp | Command::Udp, None) => return Err(WireError::MissingDestination),
        (Command::Mux | Command::Reverse, None) => 0,
        (Command::Mux | Command::Reverse, Some(_)) => {
            return Err(WireError::UnexpectedDestination);
        }
    };
    let header_len = 1 + 16 + 1 + encoded_addons.len() + 1 + destination_len;
    let mut output = Vec::new();
    output
        .try_reserve_exact(header_len)
        .map_err(|_| WireError::AllocationFailed)?;
    output.push(VERSION);
    output.extend_from_slice(&request.user_id);
    output.push(
        u8::try_from(encoded_addons.len())
            .map_err(|_| WireError::AddonsTooLong(encoded_addons.len()))?,
    );
    output.extend_from_slice(&encoded_addons);
    output.push(request.command as u8);

    if let Some(destination) = request.destination.as_ref() {
        encode_destination(&mut output, destination)?;
    }
    debug_assert_eq!(output.len(), header_len);
    writer.write_all(&output)?;
    Ok(())
}

/// Decodes one complete VLESS v0 request header from a stream.
///
/// The function consumes exactly the header and leaves payload bytes unread.
///
/// # Errors
///
/// Returns an error for truncation, unsupported version/command, malformed
/// addons, invalid address data, or bounded allocation failure.
pub fn decode_request<R: Read>(reader: &mut R) -> Result<RequestHeader, WireError> {
    let version = read_byte(reader)?;
    if version != VERSION {
        return Err(WireError::UnsupportedVersion(version));
    }

    let mut user_id = [0u8; 16];
    reader.read_exact(&mut user_id)?;
    let addons = decode_addons(reader)?;
    let command = Command::try_from(read_byte(reader)?)?;
    let destination = match command {
        Command::Tcp | Command::Udp => Some(decode_destination(reader)?),
        Command::Mux | Command::Reverse => None,
    };
    Ok(RequestHeader {
        user_id,
        command,
        destination,
        addons,
    })
}

/// Encodes the VLESS v0 response header.
///
/// # Errors
///
/// Returns an error for oversized addons, allocation failure, or stream write
/// failure.
pub fn encode_response<W: Write>(writer: &mut W, addons: &HeaderAddons) -> Result<(), WireError> {
    let encoded = addons::encode(addons)?;
    let addons_len =
        u8::try_from(encoded.len()).map_err(|_| WireError::AddonsTooLong(encoded.len()))?;
    let mut output = [0u8; MAX_ADDONS_LEN + 2];
    let Some((frame, _)) = output.split_at_mut_checked(2 + encoded.len()) else {
        return Err(WireError::AddonsTooLong(encoded.len()));
    };
    let Some((head, body)) = frame.split_at_mut_checked(2) else {
        return Err(WireError::AddonsTooLong(encoded.len()));
    };
    head.copy_from_slice(&[VERSION, addons_len]);
    body.copy_from_slice(&encoded);
    writer.write_all(frame)?;
    Ok(())
}

/// Decodes the VLESS v0 response header and leaves response payload unread.
///
/// # Errors
///
/// Returns an error for truncation, an unsupported version, malformed addons,
/// or bounded allocation failure.
pub fn decode_response<R: Read>(reader: &mut R) -> Result<HeaderAddons, WireError> {
    let version = read_byte(reader)?;
    if version != VERSION {
        return Err(WireError::UnsupportedVersion(version));
    }
    decode_addons(reader)
}

fn encode_destination(output: &mut Vec<u8>, destination: &Destination) -> Result<(), WireError> {
    output.extend_from_slice(&destination.port.to_be_bytes());
    match &destination.address {
        Address::Ipv4(address) => {
            output.push(ADDRESS_IPV4);
            output.extend_from_slice(&address.octets());
        }
        Address::Domain(domain) => {
            validate_domain(domain)?;
            output.push(ADDRESS_DOMAIN);
            output.push(
                u8::try_from(domain.len()).map_err(|_| WireError::DomainTooLong(domain.len()))?,
            );
            output.extend_from_slice(domain.as_bytes());
        }
        Address::Ipv6(address) => {
            output.push(ADDRESS_IPV6);
            output.extend_from_slice(&address.octets());
        }
    }
    Ok(())
}

fn encoded_destination_len(destination: &Destination) -> Result<usize, WireError> {
    Ok(match &destination.address {
        Address::Ipv4(_) => 2 + 1 + 4,
        Address::Domain(domain) => {
            validate_domain(domain)?;
            2 + 1 + 1 + domain.len()
        }
        Address::Ipv6(_) => 2 + 1 + 16,
    })
}

fn decode_destination<R: Read>(reader: &mut R) -> Result<Destination, WireError> {
    let mut port = [0u8; 2];
    reader.read_exact(&mut port)?;
    let address = match read_byte(reader)? {
        ADDRESS_IPV4 => {
            let mut octets = [0u8; 4];
            reader.read_exact(&mut octets)?;
            Address::Ipv4(Ipv4Addr::from(octets))
        }
        ADDRESS_DOMAIN => decode_domain(reader)?,
        ADDRESS_IPV6 => {
            let mut octets = [0u8; 16];
            reader.read_exact(&mut octets)?;
            Address::Ipv6(Ipv6Addr::from(octets))
        }
        kind => return Err(WireError::InvalidAddressType(kind)),
    };
    Ok(Destination {
        port: u16::from_be_bytes(port),
        address,
    })
}

fn decode_domain<R: Read>(reader: &mut R) -> Result<Address, WireError> {
    let length = usize::from(read_byte(reader)?);
    if length == 0 {
        return Err(WireError::EmptyDomain);
    }
    let mut bytes = [0u8; MAX_DOMAIN_LEN];
    let Some((slice, _)) = bytes.split_at_mut_checked(length) else {
        return Err(WireError::DomainTooLong(length));
    };
    reader.read_exact(slice)?;
    let domain = std::str::from_utf8(slice).map_err(|_| WireError::InvalidDomain)?;

    if let Some(address) = parse_domain_as_ip(domain) {
        return Ok(match address {
            IpAddr::V4(address) => Address::Ipv4(address),
            IpAddr::V6(address) => Address::Ipv6(address),
        });
    }
    validate_domain(domain)?;
    let mut owned = String::new();
    owned
        .try_reserve_exact(domain.len())
        .map_err(|_| WireError::AllocationFailed)?;
    owned.push_str(domain);
    Ok(Address::Domain(owned))
}

fn parse_domain_as_ip(domain: &str) -> Option<IpAddr> {
    let first = domain.as_bytes().first().copied()?;
    let candidate = if let Some(inner) = domain.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
    {
        inner
    } else if first.is_ascii_digit() {
        domain
    } else {
        return None;
    };

    let address = IpAddr::from_str(candidate).ok()?;
    Some(match address {
        IpAddr::V6(address) => address
            .to_ipv4_mapped()
            .map_or(IpAddr::V6(address), IpAddr::V4),
        IpAddr::V4(address) => IpAddr::V4(address),
    })
}

fn validate_domain(domain: &str) -> Result<(), WireError> {
    if domain.is_empty() {
        return Err(WireError::EmptyDomain);
    }
    if domain.len() > MAX_DOMAIN_LEN {
        return Err(WireError::DomainTooLong(domain.len()));
    }
    if !domain
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_'))
    {
        return Err(WireError::InvalidDomain);
    }
    Ok(())
}

fn decode_addons<R: Read>(reader: &mut R) -> Result<HeaderAddons, WireError> {
    let length = usize::from(read_byte(reader)?);
    let mut buffer = [0u8; MAX_ADDONS_LEN];
    let Some((slice, _)) = buffer.split_at_mut_checked(length) else {
        return Err(WireError::AddonsTooLong(length));
    };
    reader.read_exact(slice)?;
    addons::decode(slice)
}

fn read_byte<R: Read>(reader: &mut R) -> Result<u8, WireError> {
    let mut byte = [0u8; 1];
    reader.read_exact(&mut byte)?;
    Ok(byte[0])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    const USER_ID: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];

    struct OneByteReader<R>(R);

    impl<R: Read> Read for OneByteReader<R> {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            let length = output.len().min(1);
            self.0.read(&mut output[..length])
        }
    }

    struct OneByteWriter(Vec<u8>);

    impl Write for OneByteWriter {
        fn write(&mut self, input: &[u8]) -> io::Result<usize> {
            let length = input.len().min(1);
            self.0.extend_from_slice(&input[..length]);
            Ok(length)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn tcp_domain() -> RequestHeader {
        RequestHeader {
            user_id: USER_ID,
            command: Command::Tcp,
            destination: Some(Destination {
                port: 443,
                address: Address::Domain("www.example.com".to_owned()),
            }),
            addons: HeaderAddons::default(),
        }
    }

    fn request_prefix(command: u8) -> Vec<u8> {
        let mut wire = vec![VERSION];
        wire.extend_from_slice(&USER_ID);
        wire.push(0);
        wire.push(command);
        wire
    }

    #[test]
    fn command_byte_classification_is_exhaustive() {
        for value in u8::MIN..=u8::MAX {
            let expected = match value {
                1 => Some(Command::Tcp),
                2 => Some(Command::Udp),
                3 => Some(Command::Mux),
                4 => Some(Command::Reverse),
                _ => None,
            };

            match (Command::try_from(value), expected) {
                (Ok(actual), Some(expected)) => assert_eq!(actual, expected),
                (Err(WireError::InvalidCommand(actual)), None) => assert_eq!(actual, value),
                (actual, expected) => {
                    panic!("unexpected command classification: {actual:?} {expected:?}")
                }
            }
        }
    }

    #[test]
    fn address_discriminator_classification_is_exhaustive() {
        for kind in u8::MIN..=u8::MAX {
            if matches!(kind, ADDRESS_IPV4 | ADDRESS_DOMAIN | ADDRESS_IPV6) {
                continue;
            }

            let mut wire = request_prefix(Command::Tcp as u8);
            wire.extend_from_slice(&[0, 80, kind]);
            assert!(matches!(
                decode_request(&mut wire.as_slice()),
                Err(WireError::InvalidAddressType(actual)) if actual == kind
            ));
        }
    }

    #[test]
    fn single_byte_domain_alphabet_matches_wire_spec() {
        for byte in u8::MIN..=u8::MAX {
            let mut wire = request_prefix(Command::Tcp as u8);
            wire.extend_from_slice(&[0, 80, ADDRESS_DOMAIN, 1, byte]);
            let accepted = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_');
            assert_eq!(
                decode_request(&mut wire.as_slice()).is_ok(),
                accepted,
                "domain byte 0x{byte:02x}"
            );
        }
    }

    #[test]
    fn fragmented_read_and_short_write_round_trip() {
        let expected = tcp_domain();
        let mut writer = OneByteWriter(Vec::new());
        encode_request(&mut writer, &expected).unwrap();
        let mut reader = OneByteReader(writer.0.as_slice());
        assert_eq!(decode_request(&mut reader).unwrap(), expected);
    }

    #[test]
    fn every_proper_prefix_of_a_valid_request_is_rejected() {
        let mut wire = Vec::new();
        encode_request(&mut wire, &tcp_domain()).unwrap();
        for end in 0..wire.len() {
            assert!(decode_request(&mut &wire[..end]).is_err(), "prefix {end}");
        }
    }

    #[test]
    fn mux_and_reverse_reject_destination_bytes_at_encode_boundary() {
        for command in [Command::Mux, Command::Reverse] {
            let request = RequestHeader {
                user_id: USER_ID,
                command,
                destination: tcp_domain().destination,
                addons: HeaderAddons::default(),
            };
            assert!(matches!(
                encode_request(&mut Vec::new(), &request),
                Err(WireError::UnexpectedDestination)
            ));
        }
    }

    #[test]
    fn tcp_and_udp_require_a_destination() {
        for command in [Command::Tcp, Command::Udp] {
            let request = RequestHeader {
                user_id: USER_ID,
                command,
                destination: None,
                addons: HeaderAddons::default(),
            };
            assert!(matches!(
                encode_request(&mut Vec::new(), &request),
                Err(WireError::MissingDestination)
            ));
        }
    }

    #[test]
    fn domain_encoded_ip_is_normalized() {
        let wire = [
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            1,
            0,
            80,
            ADDRESS_DOMAIN,
            7,
            b'1',
            b'.',
            b'2',
            b'.',
            b'3',
            b'.',
            b'4',
        ];
        let decoded = decode_request(&mut wire.as_slice()).unwrap();
        assert_eq!(
            decoded.destination.unwrap().address,
            Address::Ipv4(Ipv4Addr::new(1, 2, 3, 4))
        );
    }

    #[test]
    fn bracketed_and_mapped_domain_ips_are_normalized() {
        for (domain, expected) in [
            ("[1.2.3.4]", Address::Ipv4(Ipv4Addr::new(1, 2, 3, 4))),
            (
                "[::ffff:192.0.2.1]",
                Address::Ipv4(Ipv4Addr::new(192, 0, 2, 1)),
            ),
            (
                "[2001:db8::1]",
                Address::Ipv6("2001:db8::1".parse::<Ipv6Addr>().unwrap()),
            ),
        ] {
            let mut wire = vec![VERSION];
            wire.extend_from_slice(&USER_ID);
            wire.extend_from_slice(&[
                0,
                Command::Tcp as u8,
                0,
                80,
                ADDRESS_DOMAIN,
                u8::try_from(domain.len()).unwrap(),
            ]);
            wire.extend_from_slice(domain.as_bytes());
            let decoded = decode_request(&mut wire.as_slice()).unwrap();
            assert_eq!(decoded.destination.unwrap().address, expected);
        }
    }

    #[test]
    fn invalid_domains_and_address_types_fail_closed() {
        let mut request = tcp_domain();
        request.destination.as_mut().unwrap().address = Address::Domain("bad/domain".to_owned());
        assert!(matches!(
            encode_request(&mut Vec::new(), &request),
            Err(WireError::InvalidDomain)
        ));

        let mut wire = Vec::new();
        encode_request(&mut wire, &tcp_domain()).unwrap();
        let address_type = 1 + 16 + 1 + 1 + 2;
        wire[address_type] = 15;
        assert!(matches!(
            decode_request(&mut wire.as_slice()),
            Err(WireError::InvalidAddressType(15))
        ));
    }

    #[test]
    fn maximum_domain_round_trips_and_configuration_errors_emit_nothing() {
        let mut request = tcp_domain();
        request.destination.as_mut().unwrap().address = Address::Domain("a".repeat(MAX_DOMAIN_LEN));
        let mut wire = Vec::new();
        encode_request(&mut wire, &request).unwrap();
        assert_eq!(decode_request(&mut wire.as_slice()).unwrap(), request);

        request.destination.as_mut().unwrap().address =
            Address::Domain("a".repeat(MAX_DOMAIN_LEN + 1));
        let mut output = Vec::new();
        assert!(matches!(
            encode_request(&mut output, &request),
            Err(WireError::DomainTooLong(_))
        ));
        assert_eq!(output, [] as [u8; 0]);
    }

    #[test]
    fn response_addons_round_trip_and_leave_payload_unread() {
        let addons = HeaderAddons {
            flow: crate::VISION_FLOW.to_owned(),
            seed: vec![4, 5, 6],
        };
        let mut writer = OneByteWriter(Vec::new());
        encode_response(&mut writer, &addons).unwrap();
        writer.0.extend_from_slice(b"payload");
        let mut reader = OneByteReader(writer.0.as_slice());
        assert_eq!(decode_response(&mut reader).unwrap(), addons);
        assert_eq!(reader.0, b"payload");
    }

    #[test]
    fn oversized_response_addons_fail_before_writing() {
        let addons = HeaderAddons {
            flow: crate::VISION_FLOW.to_owned(),
            seed: vec![0; MAX_ADDONS_LEN],
        };
        let mut output = Vec::new();
        assert!(matches!(
            encode_response(&mut output, &addons),
            Err(WireError::AddonsTooLong(_))
        ));
        assert_eq!(output, [] as [u8; 0]);
    }

    #[test]
    fn request_debug_redacts_user_id_and_seed() {
        let request = RequestHeader {
            user_id: [222; 16],
            command: Command::Mux,
            destination: None,
            addons: HeaderAddons {
                flow: crate::VISION_FLOW.to_owned(),
                seed: vec![173, 190, 239],
            },
        };

        let debug = format!("{request:?}");
        assert!(debug.contains("[redacted]"));
        assert!(debug.contains("seed_len: 3"));
        for secret_byte in ["222", "173", "190", "239"] {
            assert!(!debug.contains(secret_byte));
        }
    }
}
