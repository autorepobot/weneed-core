#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::allow_attributes_without_reason,
    )
)]

//! Bounded, runtime-independent SOCKS4, `SOCKS4a`, SOCKS5 and RFC 1929 primitives.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

mod socks4;
pub use socks4::{
    Socks4Command, Socks4Connect, Socks4Request, Socks4WireError, decode_socks4_connect,
    decode_socks4_request, encode_socks4_connect_reply, encode_socks4_reply,
};

const SOCKS_VERSION: u8 = 5;
const PASSWORD_AUTH_VERSION: u8 = 1;

/// Maximum storage a runtime may dedicate to an incomplete SOCKS handshake.
///
/// Every valid request accepted by this crate is smaller than this limit. The
/// runtime owns enforcement because a decoder deliberately leaves pipelined
/// application bytes untouched.
pub const MAX_HANDSHAKE_BUFFER_BYTES: usize = 1_024;

/// Result of decoding one frame from the beginning of a byte slice.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DecodeStatus<T> {
    /// More bytes are required; `minimum` is the total input length needed for
    /// the next decoding decision.
    NeedMore { minimum: usize },
    /// One frame was decoded. Bytes after `consumed` belong to the next frame
    /// or to the proxied application stream.
    Complete { value: T, consumed: usize },
}

/// Authentication methods understood by the SOCKS frontend.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum AuthMethod {
    /// RFC 1928 no-authentication method.
    NoAuth = 0x00,
    /// RFC 1929 username/password method.
    Password = 0x02,
    /// Server response indicating that no offered method is acceptable.
    NoAcceptable = 0xff,
}

impl AuthMethod {
    const fn wire_value(self) -> u8 {
        self as u8
    }
}

/// A bounded set of methods offered by a client.
#[derive(Clone, Eq, PartialEq)]
pub struct MethodOffer {
    methods: [u64; 4],
    encoded_count: u8,
}

impl MethodOffer {
    /// Returns whether the exact method byte was present in the request.
    #[must_use]
    pub fn supports(&self, method: AuthMethod) -> bool {
        let method = usize::from(method.wire_value());
        let word = method / u64::BITS as usize;
        let bit = method % u64::BITS as usize;
        self.methods
            .get(word)
            .is_some_and(|bits| bits & (1_u64 << bit) != 0)
    }
}

impl fmt::Debug for MethodOffer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MethodOffer")
            .field("encoded_count", &self.encoded_count)
            .finish_non_exhaustive()
    }
}

/// Decode one RFC 1928 method-negotiation request without consuming a suffix.
///
/// # Errors
///
/// Returns a stable error when the version or method count is invalid.
pub fn decode_method_request(input: &[u8]) -> Result<DecodeStatus<MethodOffer>, SocksWireError> {
    let Some(&version) = input.first() else {
        return Ok(DecodeStatus::NeedMore { minimum: 1 });
    };
    if version != SOCKS_VERSION {
        return Err(SocksWireError::UnsupportedVersion { actual: version });
    }
    let Some(&encoded_count) = input.get(1) else {
        return Ok(DecodeStatus::NeedMore { minimum: 2 });
    };
    if encoded_count == 0 {
        return Err(SocksWireError::ZeroMethods);
    }
    let required = 2 + usize::from(encoded_count);
    let Some(method_bytes) = input.get(2..required) else {
        return Ok(DecodeStatus::NeedMore { minimum: required });
    };

    let mut methods = [0_u64; 4];
    for &method in method_bytes {
        let method = usize::from(method);
        if let Some(slot) = methods.get_mut(method / u64::BITS as usize) {
            *slot |= 1_u64 << (method % u64::BITS as usize);
        }
    }

    Ok(DecodeStatus::Complete {
        value: MethodOffer {
            methods,
            encoded_count,
        },
        consumed: required,
    })
}

/// Encode one RFC 1928 method-selection response.
#[must_use]
pub const fn encode_method_selection(method: AuthMethod) -> [u8; 2] {
    [SOCKS_VERSION, method.wire_value()]
}

/// Borrowed RFC 1929 credentials.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct PasswordRequest<'a> {
    username: &'a [u8],
    password: &'a [u8],
}

impl<'a> PasswordRequest<'a> {
    /// Return the username bytes exactly as encoded on the wire.
    #[must_use]
    pub const fn username(&self) -> &'a [u8] {
        self.username
    }

    /// Return the password bytes exactly as encoded on the wire.
    #[must_use]
    pub const fn password(&self) -> &'a [u8] {
        self.password
    }
}

impl fmt::Debug for PasswordRequest<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PasswordRequest")
            .field(
                "credential_lengths",
                &(self.username.len(), self.password.len()),
            )
            .finish_non_exhaustive()
    }
}

/// Decode one RFC 1929 username/password request without consuming a suffix.
///
/// # Errors
///
/// Returns a stable error for an invalid version or an empty credential field.
pub fn decode_password_request(
    input: &[u8],
) -> Result<DecodeStatus<PasswordRequest<'_>>, SocksWireError> {
    let Some(&version) = input.first() else {
        return Ok(DecodeStatus::NeedMore { minimum: 1 });
    };
    if version != PASSWORD_AUTH_VERSION {
        return Err(SocksWireError::UnsupportedAuthVersion { actual: version });
    }
    let Some(&raw_username_len) = input.get(1) else {
        return Ok(DecodeStatus::NeedMore { minimum: 2 });
    };

    let username_length = usize::from(raw_username_len);
    if username_length == 0 {
        return Err(SocksWireError::EmptyUsername);
    }
    let password_length_offset = 2 + username_length;
    let required_for_password_length = password_length_offset + 1;
    let Some(&raw_password_len) = input.get(password_length_offset) else {
        return Ok(DecodeStatus::NeedMore {
            minimum: required_for_password_length,
        });
    };

    let password_length = usize::from(raw_password_len);
    if password_length == 0 {
        return Err(SocksWireError::EmptyPassword);
    }
    let required = required_for_password_length + password_length;
    let Some((username, password)) = input
        .get(2..password_length_offset)
        .zip(input.get(required_for_password_length..required))
    else {
        return Ok(DecodeStatus::NeedMore { minimum: required });
    };

    Ok(DecodeStatus::Complete {
        value: PasswordRequest { username, password },
        consumed: required,
    })
}

/// Encode one RFC 1929 authentication response.
#[must_use]
pub const fn encode_password_response(accepted: bool) -> [u8; 2] {
    [PASSWORD_AUTH_VERSION, if accepted { 0 } else { 1 }]
}

/// A SOCKS destination host borrowed from a request where possible.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum SocksHost<'a> {
    /// A wire-encoded IPv4 or IPv6 address.
    Ip(IpAddr),
    /// Opaque domain bytes; interpretation and resolution belong downstream.
    Domain(&'a [u8]),
}

impl fmt::Debug for SocksHost<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(IpAddr::V4(_)) => formatter.write_str("Ip(V4(<redacted>))"),
            Self::Ip(IpAddr::V6(_)) => formatter.write_str("Ip(V6(<redacted>))"),
            Self::Domain(domain) => formatter
                .debug_struct("Domain")
                .field("length", &domain.len())
                .finish_non_exhaustive(),
        }
    }
}

/// Supported RFC 1928 request commands.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum SocksCommand {
    Connect = 1,
    Bind = 2,
    UdpAssociate = 3,
}

/// One supported RFC 1928 request (`CONNECT` or `BIND`).
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct SocksRequest<'a> {
    command: SocksCommand,
    host: SocksHost<'a>,
    port: u16,
}

impl<'a> SocksRequest<'a> {
    /// Return the SOCKS5 command (`CONNECT` or `BIND`).
    #[must_use]
    pub const fn command(&self) -> SocksCommand {
        self.command
    }

    /// Return the requested host.
    #[must_use]
    pub const fn host(&self) -> SocksHost<'a> {
        self.host
    }

    /// Return the requested port (`0` permitted for `BIND`).
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }
}

impl fmt::Debug for SocksRequest<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SocksRequest")
            .field("command", &self.command)
            .field("host", &self.host)
            .field("port", &"<redacted>")
            .finish()
    }
}

/// One supported RFC 1928 TCP CONNECT request.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ConnectRequest<'a> {
    host: SocksHost<'a>,
    port: u16,
}

impl<'a> ConnectRequest<'a> {
    /// Return the requested destination host.
    #[must_use]
    pub const fn host(&self) -> SocksHost<'a> {
        self.host
    }

    /// Return the requested nonzero destination port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }
}

impl fmt::Debug for ConnectRequest<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConnectRequest")
            .field("host", &self.host)
            .field("port", &"<redacted>")
            .finish()
    }
}

/// Decode one RFC 1928 TCP CONNECT request without consuming a payload suffix.
///
/// # Errors
///
/// Returns a stable error for an invalid envelope, unsupported command or
/// address type, empty domain, or zero destination port.
pub fn decode_connect_request(
    input: &[u8],
) -> Result<DecodeStatus<ConnectRequest<'_>>, SocksWireError> {
    match decode_socks5_envelope(input, false, false)? {
        DecodeStatus::NeedMore { minimum } => Ok(DecodeStatus::NeedMore { minimum }),
        DecodeStatus::Complete { value, consumed } => Ok(DecodeStatus::Complete {
            value: ConnectRequest {
                host: value.host,
                port: value.port,
            },
            consumed,
        }),
    }
}

/// Decode one RFC 1928 `CONNECT` (`0x01`) or `BIND` (`0x02`) request without consuming a payload suffix.
///
/// # Errors
///
/// Returns a stable error for an invalid envelope, unsupported command or
/// address type, empty domain, or zero destination port on `CONNECT`.
pub fn decode_socks5_request(
    input: &[u8],
) -> Result<DecodeStatus<SocksRequest<'_>>, SocksWireError> {
    decode_socks5_envelope(input, true, false)
}

/// Decode one RFC 1928 `CONNECT` (`0x01`), optional `BIND` (`0x02`), and optional `UDP ASSOCIATE` (`0x03`)
/// request without consuming a payload suffix.
///
/// # Errors
///
/// Returns a stable error for an invalid envelope, unsupported command or
/// address type, empty domain, or zero destination port on `CONNECT`.
pub fn decode_socks5_request_with_options(
    input: &[u8],
    allow_bind: bool,
    allow_udp_associate: bool,
) -> Result<DecodeStatus<SocksRequest<'_>>, SocksWireError> {
    decode_socks5_envelope(input, allow_bind, allow_udp_associate)
}

fn decode_socks5_envelope(
    input: &[u8],
    allow_bind: bool,
    allow_udp_associate: bool,
) -> Result<DecodeStatus<SocksRequest<'_>>, SocksWireError> {
    let Some(&version) = input.first() else {
        return Ok(DecodeStatus::NeedMore { minimum: 1 });
    };
    if version != SOCKS_VERSION {
        return Err(SocksWireError::UnsupportedVersion { actual: version });
    }
    let Some(&cmd_byte) = input.get(1) else {
        return Ok(DecodeStatus::NeedMore { minimum: 2 });
    };
    let command = match cmd_byte {
        1 => SocksCommand::Connect,
        2 if allow_bind => SocksCommand::Bind,
        3 if allow_udp_associate => SocksCommand::UdpAssociate,
        other => return Err(SocksWireError::UnsupportedCommand { command: other }),
    };
    let Some(&reserved) = input.get(2) else {
        return Ok(DecodeStatus::NeedMore { minimum: 3 });
    };
    if reserved != 0 {
        return Err(SocksWireError::InvalidReserved { actual: reserved });
    }
    let Some(&address_type) = input.get(3) else {
        return Ok(DecodeStatus::NeedMore { minimum: 4 });
    };

    match address_type {
        1 => decode_ipv4_request(input, command),
        3 => decode_domain_request(input, command),
        4 => decode_ipv6_request(input, command),
        address_type => Err(SocksWireError::UnsupportedAddressType { address_type }),
    }
}

fn decode_ipv4_request(
    input: &[u8],
    command: SocksCommand,
) -> Result<DecodeStatus<SocksRequest<'_>>, SocksWireError> {
    const REQUIRED: usize = 10;
    let Some(&[_, _, _, _, a, b, c, d, p0, p1]) = input.first_chunk::<REQUIRED>() else {
        return Ok(DecodeStatus::NeedMore { minimum: REQUIRED });
    };
    let host = SocksHost::Ip(IpAddr::V4(Ipv4Addr::new(a, b, c, d)));
    complete_socks5_request(command, host, [p0, p1], REQUIRED)
}

fn decode_ipv6_request(
    input: &[u8],
    command: SocksCommand,
) -> Result<DecodeStatus<SocksRequest<'_>>, SocksWireError> {
    const REQUIRED: usize = 22;
    let Some(bytes) = input.first_chunk::<REQUIRED>() else {
        return Ok(DecodeStatus::NeedMore { minimum: REQUIRED });
    };
    let mut octets = [0_u8; 16];
    octets.copy_from_slice(&bytes[4..20]);
    let host = SocksHost::Ip(IpAddr::V6(Ipv6Addr::from(octets)));
    complete_socks5_request(command, host, [bytes[20], bytes[21]], REQUIRED)
}

fn decode_domain_request(
    input: &[u8],
    command: SocksCommand,
) -> Result<DecodeStatus<SocksRequest<'_>>, SocksWireError> {
    let Some(&raw_len) = input.get(4) else {
        return Ok(DecodeStatus::NeedMore { minimum: 5 });
    };
    let domain_length = usize::from(raw_len);
    if domain_length == 0 {
        return Err(SocksWireError::EmptyDomain);
    }
    let required = 7 + domain_length;
    let Some((domain, port_slice)) = input
        .get(5..5 + domain_length)
        .zip(input.get(5 + domain_length..required))
    else {
        return Ok(DecodeStatus::NeedMore { minimum: required });
    };
    let Some(&port_bytes) = port_slice.first_chunk::<2>() else {
        return Ok(DecodeStatus::NeedMore { minimum: required });
    };
    let host = SocksHost::Domain(domain);
    complete_socks5_request(command, host, port_bytes, required)
}

fn complete_socks5_request(
    command: SocksCommand,
    host: SocksHost<'_>,
    port_bytes: [u8; 2],
    consumed: usize,
) -> Result<DecodeStatus<SocksRequest<'_>>, SocksWireError> {
    let port = u16::from_be_bytes(port_bytes);
    if command == SocksCommand::Connect && port == 0 {
        return Err(SocksWireError::ZeroPort);
    }
    Ok(DecodeStatus::Complete {
        value: SocksRequest {
            command,
            host,
            port,
        },
        consumed,
    })
}

/// Stable, non-secret SOCKS wire failure categories.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocksWireError {
    /// The outer SOCKS version was not version 5.
    UnsupportedVersion { actual: u8 },
    /// A method request offered zero methods.
    ZeroMethods,
    /// The RFC 1929 sub-negotiation version was not version 1.
    UnsupportedAuthVersion { actual: u8 },
    /// RFC 1929 encoded an empty username.
    EmptyUsername,
    /// RFC 1929 encoded an empty password.
    EmptyPassword,
    /// The request command was not TCP CONNECT.
    UnsupportedCommand { command: u8 },
    /// The reserved request byte was nonzero.
    InvalidReserved { actual: u8 },
    /// The address type was not IPv4, domain, or IPv6.
    UnsupportedAddressType { address_type: u8 },
    /// A domain address had zero length.
    EmptyDomain,
    /// The requested destination port was zero.
    ZeroPort,
}

impl fmt::Display for SocksWireError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion { actual } => {
                write!(formatter, "unsupported SOCKS version {actual}")
            }
            Self::ZeroMethods => formatter.write_str("SOCKS request offered zero methods"),
            Self::UnsupportedAuthVersion { actual } => {
                write!(formatter, "unsupported password-auth version {actual}")
            }
            Self::EmptyUsername => formatter.write_str("password-auth username is empty"),
            Self::EmptyPassword => formatter.write_str("password-auth password is empty"),
            Self::UnsupportedCommand { command } => {
                write!(formatter, "unsupported SOCKS command {command}")
            }
            Self::InvalidReserved { actual } => {
                write!(formatter, "invalid SOCKS reserved byte {actual}")
            }
            Self::UnsupportedAddressType { address_type } => {
                write!(formatter, "unsupported SOCKS address type {address_type}")
            }
            Self::EmptyDomain => formatter.write_str("SOCKS destination domain is empty"),
            Self::ZeroPort => formatter.write_str("SOCKS destination port is zero"),
        }
    }
}

impl std::error::Error for SocksWireError {}

/// RFC 1928 CONNECT reply codes.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum SocksReplyCode {
    /// Request granted.
    Succeeded = 0,
    /// General SOCKS server failure.
    GeneralFailure = 1,
    /// Connection not allowed by policy.
    ConnectionNotAllowed = 2,
    /// Network unreachable.
    NetworkUnreachable = 3,
    /// Host unreachable.
    HostUnreachable = 4,
    /// Connection refused by the destination.
    ConnectionRefused = 5,
    /// TTL expired.
    TtlExpired = 6,
    /// Command not supported.
    CommandNotSupported = 7,
    /// Address type not supported.
    AddressTypeNotSupported = 8,
}

/// Exact bytes for one IPv4 or IPv6 SOCKS CONNECT reply.
#[derive(Clone, Eq, PartialEq)]
pub struct ConnectReply {
    bytes: [u8; 22],
    length: usize,
}

impl ConnectReply {
    /// Return only the initialized reply bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.bytes.get(..self.length).unwrap_or(&self.bytes)
    }
}

impl fmt::Debug for ConnectReply {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConnectReply")
            .field("length", &self.length)
            .finish_non_exhaustive()
    }
}

/// Encode a CONNECT reply using the actual bound listener or outbound address.
#[must_use]
pub fn encode_connect_reply(code: SocksReplyCode, bound: SocketAddr) -> ConnectReply {
    let mut bytes = [0_u8; 22];
    bytes[0] = SOCKS_VERSION;
    bytes[1] = code as u8;
    match bound {
        SocketAddr::V4(bound) => {
            bytes[3] = 1;
            bytes[4..8].copy_from_slice(&bound.ip().octets());
            bytes[8..10].copy_from_slice(&bound.port().to_be_bytes());
            ConnectReply { bytes, length: 10 }
        }
        SocketAddr::V6(bound) => {
            bytes[3] = 4;
            bytes[4..20].copy_from_slice(&bound.ip().octets());
            bytes[20..22].copy_from_slice(&bound.port().to_be_bytes());
            ConnectReply { bytes, length: 22 }
        }
    }
}

/// Encode a SOCKS5 RFC 1928 §6 reply carrying a domain name (`ATYP = 0x03`, e.g.
/// `UDP ASSOCIATE` with domain `udpAdvertiseAddress`).
///
/// Returns `None` if `domain` is empty or exceeds the 255-byte RFC 1928 domain length limit.
#[must_use]
pub fn encode_connect_reply_domain(
    code: SocksReplyCode,
    domain: &str,
    port: u16,
) -> Option<Vec<u8>> {
    let domain_bytes = domain.as_bytes();
    if domain_bytes.is_empty() || domain_bytes.len() > usize::from(u8::MAX) {
        return None;
    }
    let mut out = Vec::with_capacity(7 + domain_bytes.len());
    out.push(SOCKS_VERSION);
    out.push(code as u8);
    out.push(0);
    out.push(3);
    out.push(u8::try_from(domain_bytes.len()).ok()?);
    out.extend_from_slice(domain_bytes);
    out.extend_from_slice(&port.to_be_bytes());
    Some(out)
}

#[cfg(test)]
mod tests {
    use std::fmt::Debug;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use super::*;

    fn assert_incomplete<T: Debug>(
        result: Result<DecodeStatus<T>, SocksWireError>,
        available: usize,
        complete_length: usize,
    ) {
        let DecodeStatus::NeedMore { minimum } = result.unwrap() else {
            panic!("prefix of length {available} unexpectedly decoded as complete");
        };
        assert!(minimum > available);
        assert!(minimum <= complete_length);
    }

    #[test]
    fn every_valid_frame_boundary_is_incremental() {
        let methods = [5, 2, 0, 2];
        for available in 0..methods.len() {
            assert_incomplete(
                decode_method_request(&methods[..available]),
                available,
                methods.len(),
            );
        }

        let password = [1, 1, b'u', 1, b'p'];
        for available in 0..password.len() {
            assert_incomplete(
                decode_password_request(&password[..available]),
                available,
                password.len(),
            );
        }

        let ipv4 = [5, 1, 0, 1, 192, 0, 2, 1, 0, 80];
        for available in 0..ipv4.len() {
            assert_incomplete(
                decode_connect_request(&ipv4[..available]),
                available,
                ipv4.len(),
            );
        }

        let mut ipv6 = vec![5, 1, 0, 4];
        ipv6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        ipv6.extend_from_slice(&443_u16.to_be_bytes());
        for available in 0..ipv6.len() {
            assert_incomplete(
                decode_connect_request(&ipv6[..available]),
                available,
                ipv6.len(),
            );
        }

        let domain = [5, 1, 0, 3, 3, b'a', b'b', b'c', 0, 53];
        for available in 0..domain.len() {
            assert_incomplete(
                decode_connect_request(&domain[..available]),
                available,
                domain.len(),
            );
        }
    }

    #[test]
    fn method_negotiation_is_incremental_and_preserves_a_pipelined_suffix() {
        assert_eq!(
            decode_method_request(&[5]).unwrap(),
            DecodeStatus::NeedMore { minimum: 2 }
        );
        assert_eq!(
            decode_method_request(&[5, 2, 0]).unwrap(),
            DecodeStatus::NeedMore { minimum: 4 }
        );

        let input = [5, 2, 0, 2, 0xde, 0xad];
        let DecodeStatus::Complete { value, consumed } = decode_method_request(&input).unwrap()
        else {
            panic!("complete method request expected");
        };
        assert_eq!(consumed, 4);
        assert!(value.supports(AuthMethod::NoAuth));
        assert!(value.supports(AuthMethod::Password));
        assert_eq!(&input[consumed..], &[0xde, 0xad]);
        assert_eq!(encode_method_selection(AuthMethod::Password), [5, 2]);
        assert_eq!(encode_method_selection(AuthMethod::NoAcceptable), [5, 0xff]);
    }

    #[test]
    fn password_auth_is_incremental_bounded_and_redacted() {
        let input = [
            1, 4, b'u', b's', b'e', b'r', 6, b's', b'e', b'c', b'r', b'e', b't', 0xaa,
        ];
        let DecodeStatus::Complete { value, consumed } = decode_password_request(&input).unwrap()
        else {
            panic!("complete password request expected");
        };
        assert_eq!(consumed, 13);
        assert_eq!(value.username(), b"user");
        assert_eq!(value.password(), b"secret");
        assert_eq!(&input[consumed..], &[0xaa]);
        let debug = format!("{value:?}");
        assert!(!debug.contains("user"));
        assert!(!debug.contains("secret"));
        assert_eq!(encode_password_response(true), [1, 0]);
        assert_eq!(encode_password_response(false), [1, 1]);
    }

    #[test]
    fn connect_decodes_ipv4_ipv6_and_domain_without_consuming_payload() {
        let ipv4 = [5, 1, 0, 1, 192, 0, 2, 1, 0x01, 0xbb, 0x11];
        let DecodeStatus::Complete { value, consumed } = decode_connect_request(&ipv4).unwrap()
        else {
            panic!("complete IPv4 request expected");
        };
        assert_eq!(consumed, 10);
        assert_eq!(
            value.host(),
            SocksHost::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
        );
        assert_eq!(value.port(), 443);
        assert_eq!(&ipv4[consumed..], &[0x11]);

        let mut ipv6 = vec![5, 1, 0, 4];
        ipv6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        ipv6.extend_from_slice(&8080_u16.to_be_bytes());
        let DecodeStatus::Complete { value, consumed } = decode_connect_request(&ipv6).unwrap()
        else {
            panic!("complete IPv6 request expected");
        };
        assert_eq!(consumed, 22);
        assert_eq!(value.host(), SocksHost::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert_eq!(value.port(), 8080);

        let domain = b"example.test";
        let mut encoded = vec![5, 1, 0, 3, u8::try_from(domain.len()).unwrap()];
        encoded.extend_from_slice(domain);
        encoded.extend_from_slice(&53_u16.to_be_bytes());
        encoded.extend_from_slice(b"payload");
        let DecodeStatus::Complete { value, consumed } = decode_connect_request(&encoded).unwrap()
        else {
            panic!("complete Domain request expected");
        };
        assert_eq!(value.host(), SocksHost::Domain(domain));
        assert_eq!(value.port(), 53);
        assert_eq!(&encoded[consumed..], b"payload");
        assert!(!format!("{value:?}").contains("example.test"));
    }

    #[test]
    fn malformed_fields_have_stable_non_secret_categories() {
        assert_eq!(
            decode_method_request(&[4, 1, 0]),
            Err(SocksWireError::UnsupportedVersion { actual: 4 })
        );
        assert_eq!(
            decode_method_request(&[5, 0]),
            Err(SocksWireError::ZeroMethods)
        );
        assert_eq!(
            decode_password_request(&[2, 1, b'u', 1, b'p']),
            Err(SocksWireError::UnsupportedAuthVersion { actual: 2 })
        );
        assert_eq!(
            decode_password_request(&[1, 0]),
            Err(SocksWireError::EmptyUsername)
        );
        assert_eq!(
            decode_password_request(&[1, 1, b'u', 0]),
            Err(SocksWireError::EmptyPassword)
        );
        assert_eq!(
            decode_connect_request(&[5, 2, 0, 1]),
            Err(SocksWireError::UnsupportedCommand { command: 2 })
        );
        assert_eq!(
            decode_connect_request(&[5, 1, 1, 1]),
            Err(SocksWireError::InvalidReserved { actual: 1 })
        );
        assert_eq!(
            decode_connect_request(&[5, 1, 0, 9]),
            Err(SocksWireError::UnsupportedAddressType { address_type: 9 })
        );
        assert_eq!(
            decode_connect_request(&[5, 1, 0, 3, 0]),
            Err(SocksWireError::EmptyDomain)
        );
        assert_eq!(
            decode_connect_request(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 0]),
            Err(SocksWireError::ZeroPort)
        );
    }

    #[test]
    fn reply_encoding_is_exact_for_both_ip_families() {
        let ipv4 = encode_connect_reply(
            SocksReplyCode::Succeeded,
            SocketAddr::from(([127, 0, 0, 1], 1080)),
        );
        assert_eq!(ipv4.as_slice(), &[5, 0, 0, 1, 127, 0, 0, 1, 0x04, 0x38]);

        let ipv6 = encode_connect_reply(
            SocksReplyCode::ConnectionRefused,
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443),
        );
        assert_eq!(ipv6.as_slice().len(), 22);
        assert_eq!(&ipv6.as_slice()[..4], &[5, 5, 0, 4]);
        assert_eq!(&ipv6.as_slice()[20..], &[0x01, 0xbb]);
        assert_eq!(MAX_HANDSHAKE_BUFFER_BYTES, 1_024);

        let reply_codes = [
            SocksReplyCode::Succeeded,
            SocksReplyCode::GeneralFailure,
            SocksReplyCode::ConnectionNotAllowed,
            SocksReplyCode::NetworkUnreachable,
            SocksReplyCode::HostUnreachable,
            SocksReplyCode::ConnectionRefused,
            SocksReplyCode::TtlExpired,
            SocksReplyCode::CommandNotSupported,
            SocksReplyCode::AddressTypeNotSupported,
        ];
        for (expected, code) in (0_u8..=8).zip(reply_codes) {
            let reply = encode_connect_reply(code, SocketAddr::from(([0, 0, 0, 0], 0)));
            assert_eq!(reply.as_slice()[1], expected);
        }
    }

    #[test]
    fn domain_reply_encoding_validates_bounds_and_encodes_atyp_03() {
        let ok = encode_connect_reply_domain(SocksReplyCode::Succeeded, "udp.relay.example", 45123)
            .expect("valid domain reply");
        assert_eq!(&ok[..5], &[5, 0, 0, 3, 17]);
        assert_eq!(&ok[5..22], b"udp.relay.example");
        assert_eq!(&ok[22..24], &45123_u16.to_be_bytes());

        assert!(encode_connect_reply_domain(SocksReplyCode::Succeeded, "", 1080).is_none());
        let too_long = "a".repeat(256);
        assert!(encode_connect_reply_domain(SocksReplyCode::Succeeded, &too_long, 1080).is_none());
        let max_len = "a".repeat(255);
        let encoded_max =
            encode_connect_reply_domain(SocksReplyCode::Succeeded, &max_len, 53).unwrap();
        assert_eq!(encoded_max.len(), 7 + 255);
        assert_eq!(encoded_max[4], 255);
    }
}
