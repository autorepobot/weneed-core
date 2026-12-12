// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use super::{ConnectRequest, DecodeStatus, SocksHost};

const SOCKS4_VERSION: u8 = 4;
const CONNECT: u8 = 1;
const BIND: u8 = 2;
const HEADER_BYTES: usize = 8;
const MAX_USER_ID_BYTES: usize = 255;
const MAX_DOMAIN_BYTES: usize = 253;

/// Stable, redacted failures for the SOCKS4 family.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Socks4WireError {
    /// The request did not start with version 4.
    WrongVersion,
    /// The listener's CONNECT decoder received another command.
    UnsupportedCommand,
    /// The CONNECT target port was zero.
    ZeroPort,
    /// The user ID did not terminate within its byte limit.
    UserIdTooLong,
    /// The destination name did not terminate within its byte limit.
    DomainTooLong,
    /// A domain-extension request carried no destination name.
    EmptyDomain,
}

/// Supported SOCKS4/4a commands.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum Socks4Command {
    Connect = CONNECT,
    Bind = BIND,
}

/// One TCP CONNECT or BIND with its borrowed SOCKS4/4a user ID.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Socks4Request<'a> {
    command: Socks4Command,
    request: ConnectRequest<'a>,
    user_id: &'a [u8],
}

impl<'a> Socks4Request<'a> {
    /// Returns the SOCKS4 command (`CONNECT` or `BIND`).
    #[must_use]
    pub const fn command(self) -> Socks4Command {
        self.command
    }

    /// Returns the destination/peer host and port without the user ID.
    #[must_use]
    pub const fn request(self) -> ConnectRequest<'a> {
        self.request
    }

    /// Returns the borrowed user ID for authorization.
    #[must_use]
    pub const fn user_id(self) -> &'a [u8] {
        self.user_id
    }
}

impl fmt::Debug for Socks4Request<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Socks4Request")
            .field("command", &self.command)
            .field("request", &self.request)
            .field("user_id", &"[redacted]")
            .finish()
    }
}

/// One TCP CONNECT with its borrowed SOCKS4 user ID.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Socks4Connect<'a> {
    request: ConnectRequest<'a>,
    user_id: &'a [u8],
}

impl<'a> Socks4Connect<'a> {
    /// Returns the destination without the user ID.
    #[must_use]
    pub const fn request(self) -> ConnectRequest<'a> {
        self.request
    }

    /// Returns the borrowed user ID for authorization.
    #[must_use]
    pub const fn user_id(self) -> &'a [u8] {
        self.user_id
    }
}

impl fmt::Debug for Socks4Connect<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Socks4Connect")
            .field("request", &self.request)
            .field("user_id", &"[redacted]")
            .finish()
    }
}

/// Decodes a bounded SOCKS4 or `SOCKS4a` TCP CONNECT and leaves its payload suffix.
///
/// # Errors
/// Returns a stable category for an invalid envelope or an oversized field.
pub fn decode_socks4_connect(
    input: &[u8],
) -> Result<DecodeStatus<Socks4Connect<'_>>, Socks4WireError> {
    match decode_socks4_inner(input, false)? {
        DecodeStatus::NeedMore { minimum } => Ok(DecodeStatus::NeedMore { minimum }),
        DecodeStatus::Complete { value, consumed } => Ok(DecodeStatus::Complete {
            value: Socks4Connect {
                request: value.request,
                user_id: value.user_id,
            },
            consumed,
        }),
    }
}

/// Decodes a bounded SOCKS4 or `SOCKS4a` CONNECT (`0x01`) or BIND (`0x02`) request.
///
/// # Errors
/// Returns a stable category for an invalid envelope or an oversized field.
pub fn decode_socks4_request(
    input: &[u8],
) -> Result<DecodeStatus<Socks4Request<'_>>, Socks4WireError> {
    decode_socks4_inner(input, true)
}

fn decode_socks4_inner(
    input: &[u8],
    allow_bind: bool,
) -> Result<DecodeStatus<Socks4Request<'_>>, Socks4WireError> {
    let Some(&[version, cmd_byte, p0, p1, ip0, ip1, ip2, ip3]) = input.first_chunk::<HEADER_BYTES>()
    else {
        return Ok(DecodeStatus::NeedMore {
            minimum: HEADER_BYTES,
        });
    };
    if version != SOCKS4_VERSION {
        return Err(Socks4WireError::WrongVersion);
    }
    let command = match cmd_byte {
        CONNECT => Socks4Command::Connect,
        BIND if allow_bind => Socks4Command::Bind,
        _ => return Err(Socks4WireError::UnsupportedCommand),
    };
    let port = u16::from_be_bytes([p0, p1]);
    if command == Socks4Command::Connect && port == 0 {
        return Err(Socks4WireError::ZeroPort);
    }
    let ip = Ipv4Addr::new(ip0, ip1, ip2, ip3);
    let (user_id, user_end) = match terminated(
        input,
        HEADER_BYTES,
        MAX_USER_ID_BYTES,
        Socks4WireError::UserIdTooLong,
    )? {
        DecodeStatus::NeedMore { minimum } => return Ok(DecodeStatus::NeedMore { minimum }),
        DecodeStatus::Complete { value, consumed } => (value, consumed),
    };
    let (host, consumed) = if matches!(ip.octets(), [0, 0, 0, last] if last != 0) {
        match terminated(
            input,
            user_end,
            MAX_DOMAIN_BYTES,
            Socks4WireError::DomainTooLong,
        )? {
            DecodeStatus::NeedMore { minimum } => return Ok(DecodeStatus::NeedMore { minimum }),
            DecodeStatus::Complete { value: [], .. } => return Err(Socks4WireError::EmptyDomain),
            DecodeStatus::Complete { value, consumed } => (SocksHost::Domain(value), consumed),
        }
    } else {
        (SocksHost::Ip(IpAddr::V4(ip)), user_end)
    };
    Ok(DecodeStatus::Complete {
        value: Socks4Request {
            command,
            request: ConnectRequest { host, port },
            user_id,
        },
        consumed,
    })
}

fn terminated(
    input: &[u8],
    offset: usize,
    limit: usize,
    too_long: Socks4WireError,
) -> Result<DecodeStatus<&[u8]>, Socks4WireError> {
    let Some(field) = input.get(offset..) else {
        return Ok(DecodeStatus::NeedMore {
            minimum: offset + 1,
        });
    };
    if let Some(end) = field.iter().take(limit + 1).position(|byte| *byte == 0)
        && let Some((value, _)) = field.split_at_checked(end)
    {
        return Ok(DecodeStatus::Complete {
            value,
            consumed: offset + end + 1,
        });
    }
    if field.len() > limit {
        return Err(too_long);
    }
    Ok(DecodeStatus::NeedMore {
        minimum: input.len() + 1,
    })
}

/// Encodes a SOCKS4/4a CONNECT or BIND reply carrying bound/peer IPv4 and port.
#[must_use]
pub const fn encode_socks4_reply(granted: bool, port: u16, ip: Ipv4Addr) -> [u8; 8] {
    let port_be = port.to_be_bytes();
    let ip_octets = ip.octets();
    [
        0,
        if granted { 90 } else { 91 },
        port_be[0],
        port_be[1],
        ip_octets[0],
        ip_octets[1],
        ip_octets[2],
        ip_octets[3],
    ]
}

/// Encodes the SOCKS4 TCP CONNECT result. The six unused address bytes are zero.
#[must_use]
pub const fn encode_socks4_connect_reply(granted: bool) -> [u8; 8] {
    encode_socks4_reply(granted, 0, Ipv4Addr::UNSPECIFIED)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_socks4a_preserves_request_suffix_and_ignores_no_terminator() {
        let request = b"\x04\x01\x01\xbb\x00\x00\x00\x01operator\0service.invalid\0payload";
        let consumed = request.len() - b"payload".len();
        for length in 0..consumed {
            assert!(matches!(
                decode_socks4_connect(&request[..length]),
                Ok(DecodeStatus::NeedMore { .. })
            ));
        }
        assert_eq!(
            decode_socks4_connect(request),
            Ok(DecodeStatus::Complete {
                value: Socks4Connect {
                    request: ConnectRequest {
                        host: SocksHost::Domain(b"service.invalid"),
                        port: 443
                    },
                    user_id: b"operator"
                },
                consumed,
            })
        );
        let mut oversized = vec![4, 1, 1, 187, 127, 0, 0, 1];
        oversized.extend_from_slice(&[b'x'; MAX_USER_ID_BYTES + 1]);
        assert_eq!(
            decode_socks4_connect(&oversized),
            Err(Socks4WireError::UserIdTooLong)
        );
    }

    #[test]
    fn socks4_bind_allows_zero_port_and_encodes_endpoint_reply() {
        let bind_any = b"\x04\x02\x00\x00\x00\x00\x00\x00operator\0";
        let DecodeStatus::Complete { value, consumed } = decode_socks4_request(bind_any).unwrap()
        else {
            panic!("complete BIND request expected");
        };
        assert_eq!(consumed, bind_any.len());
        assert_eq!(value.command(), Socks4Command::Bind);
        assert_eq!(value.request().port(), 0);
        assert_eq!(
            value.request().host(),
            SocksHost::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        );
        assert_eq!(decode_socks4_connect(bind_any), Err(Socks4WireError::UnsupportedCommand));
        assert_eq!(
            encode_socks4_reply(true, 0x1234, Ipv4Addr::LOCALHOST),
            [0, 90, 0x12, 0x34, 127, 0, 0, 1]
        );
        assert_eq!(
            encode_socks4_reply(false, 0, Ipv4Addr::UNSPECIFIED),
            [0, 91, 0, 0, 0, 0, 0, 0]
        );
    }
}
