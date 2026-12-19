// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! NW3 flow setup wire framing: `FlowStart`, `NowhereAddress`, `Request`,
//! `SetupResult`, and Egress `RegistrationResult`.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::num::NonZeroU16;

use bytes::{BufMut, BytesMut};
use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};

/// Address type discriminator for IPv4 (`0x01`).
pub const ADDRESS_TYPE_IPV4: u8 = 0x01;
/// Address type discriminator for DNS domain (`0x03`).
pub const ADDRESS_TYPE_DOMAIN: u8 = 0x03;
/// Address type discriminator for IPv6 (`0x04`).
pub const ADDRESS_TYPE_IPV6: u8 = 0x04;

/// Maximum wire domain length in ASCII DNS presentation form (`253`).
pub const MAX_DOMAIN_LEN: usize = 253;
/// Maximum single DNS label length (`63`).
pub const MAX_DOMAIN_LABEL_LEN: usize = 63;

/// Errors returned while constructing or decoding NW3 flow setup wire structures.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WireError {
    /// Additional wire bytes are required to finish decoding.
    Incomplete,
    /// Unknown address type discriminator byte.
    InvalidAddressType(u8),
    /// Port zero is forbidden on the wire.
    ZeroPort,
    /// Domain is empty, exceeds 253 bytes, fails IDNA conversion, has an empty
    /// label, trailing dot, invalid label character, or leading/trailing hyphen.
    InvalidDomain,
    /// IPv6 scope identifiers (`%...`) are forbidden in NW3 addresses.
    Ipv6ScopeIdUnsupported,
    /// Unknown `SetupResult` wire byte.
    InvalidSetupResult(u8),
    /// Unknown `RegistrationResult` wire byte.
    InvalidRegistrationResult(u8),
    /// UDP body (`Address || Payload`) is empty or exceeds 65,535 bytes.
    InvalidUdpBodyLength(usize),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete => f.write_str("incomplete NW3 wire message"),
            Self::InvalidAddressType(ty) => write!(f, "invalid NW3 address type 0x{ty:02x}"),
            Self::ZeroPort => f.write_str("NW3 address port must be nonzero"),
            Self::InvalidDomain => f.write_str("invalid NW3 domain name"),
            Self::Ipv6ScopeIdUnsupported => f.write_str("IPv6 scope ID is unsupported in NW3"),
            Self::InvalidSetupResult(code) => write!(f, "invalid NW3 SetupResult 0x{code:02x}"),
            Self::InvalidRegistrationResult(code) => {
                write!(f, "invalid NW3 RegistrationResult 0x{code:02x}")
            }
            Self::InvalidUdpBodyLength(len) => {
                write!(f, "invalid NW3 UDP body length {len} (expected 1..=65535)")
            }
        }
    }
}

impl std::error::Error for WireError {}

/// Leading flow kind discriminator (`FlowStart`).
///
/// Bit 0 selects TCP (`0`) or UDP (`1`). Bits 7..=1 are sent as zero and
/// ignored on decode.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum FlowStart {
    /// Reliable TCP byte stream (`0x00`).
    Tcp,
    /// Addressed UDP datagram association (`0x01`).
    Udp,
}

impl FlowStart {
    /// Encodes `FlowStart` with reserved bits 7..=1 cleared to zero.
    #[must_use]
    pub const fn encode(self) -> u8 {
        match self {
            Self::Tcp => 0x00,
            Self::Udp => 0x01,
        }
    }

    /// Decodes `FlowStart` from a single wire byte, ignoring reserved bits 7..=1.
    #[must_use]
    pub const fn decode(byte: u8) -> Self {
        if (byte & 0x01) == 0 {
            Self::Tcp
        } else {
            Self::Udp
        }
    }
}

/// Validated ASCII DNS domain in NW3 presentation form (`1..=253` bytes,
/// labels `1..=63` `[A-Za-z0-9-]` without leading/trailing hyphens, empty
/// labels, or trailing dot).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct NowhereDomain(Box<str>);

impl NowhereDomain {
    /// Validates an ASCII domain or converts a Unicode domain via UTS #46 IDNA
    /// into strict NW3 ASCII DNS presentation form.
    ///
    /// # Errors
    /// Returns [`WireError::InvalidDomain`] if the input is empty, has a
    /// trailing dot, fails IDNA conversion, or violates NW3 label/length rules.
    pub fn new(domain: &str) -> Result<Self, WireError> {
        if domain.is_empty() || domain.ends_with('.') {
            return Err(WireError::InvalidDomain);
        }
        let ascii = if domain.is_ascii() {
            validate_wire_ascii_domain(domain.as_bytes())?;
            domain.to_owned()
        } else {
            let converted = Uts46::new()
                .to_ascii(
                    domain.as_bytes(),
                    AsciiDenyList::STD3,
                    Hyphens::Allow,
                    DnsLength::Ignore,
                )
                .map_err(|_| WireError::InvalidDomain)?
                .into_owned();
            validate_wire_ascii_domain(converted.as_bytes())?;
            converted
        };
        Ok(Self(ascii.into_boxed_str()))
    }

    /// Decodes a domain directly from on-wire bytes, requiring strict ASCII DNS
    /// presentation form without performing Unicode IDNA conversion.
    ///
    /// # Errors
    /// Returns [`WireError::InvalidDomain`] if `bytes` is not valid NW3 ASCII
    /// DNS presentation form.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, WireError> {
        let s = validate_wire_ascii_domain(bytes)?;
        Ok(Self(s.into()))
    }

    /// Returns the validated ASCII domain string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the wire byte slice of the ASCII domain.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Returns the byte length (`1..=253`) of the domain name.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Always returns `false` because empty domains are rejected at construction.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Display for NowhereDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn validate_wire_ascii_domain(bytes: &[u8]) -> Result<&str, WireError> {
    if bytes.is_empty() || bytes.len() > MAX_DOMAIN_LEN {
        return Err(WireError::InvalidDomain);
    }
    for label in bytes.split(|&b| b == b'.') {
        if label.is_empty() || label.len() > MAX_DOMAIN_LABEL_LEN {
            return Err(WireError::InvalidDomain);
        }
        if label[0] == b'-' || label[label.len() - 1] == b'-' {
            return Err(WireError::InvalidDomain);
        }
        if !label
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(WireError::InvalidDomain);
        }
    }
    std::str::from_utf8(bytes).map_err(|_| WireError::InvalidDomain)
}

/// NW3 target or datagram source/destination address (`IPv4`, `Domain`, `IPv6`).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum NowhereAddress {
    /// Type `0x01`: 4-byte IPv4 address + nonzero big-endian port.
    Ipv4(Ipv4Addr, NonZeroU16),
    /// Type `0x03`: 1-byte length + ASCII domain + nonzero big-endian port.
    Domain(NowhereDomain, NonZeroU16),
    /// Type `0x04`: 16-byte IPv6 address (without scope ID) + nonzero big-endian port.
    Ipv6(Ipv6Addr, NonZeroU16),
}

impl NowhereAddress {
    /// Constructs an IPv4 address, rejecting port zero.
    ///
    /// # Errors
    /// Returns [`WireError::ZeroPort`] if `port == 0`.
    pub fn ipv4(ip: Ipv4Addr, port: u16) -> Result<Self, WireError> {
        let port = NonZeroU16::new(port).ok_or(WireError::ZeroPort)?;
        Ok(Self::Ipv4(ip, port))
    }

    /// Constructs an IPv6 address (16 octets without scope ID), rejecting port zero.
    ///
    /// # Errors
    /// Returns [`WireError::ZeroPort`] if `port == 0`.
    pub fn ipv6(ip: Ipv6Addr, port: u16) -> Result<Self, WireError> {
        let port = NonZeroU16::new(port).ok_or(WireError::ZeroPort)?;
        Ok(Self::Ipv6(ip, port))
    }

    /// Constructs a domain address (converting Unicode to ASCII IDNA if needed),
    /// rejecting port zero and invalid domains.
    ///
    /// # Errors
    /// Returns [`WireError::ZeroPort`] if `port == 0`, or [`WireError::InvalidDomain`]
    /// if `domain` fails validation.
    pub fn domain(domain: &str, port: u16) -> Result<Self, WireError> {
        let port = NonZeroU16::new(port).ok_or(WireError::ZeroPort)?;
        Ok(Self::Domain(NowhereDomain::new(domain)?, port))
    }

    /// Converts a [`SocketAddr`] into an NW3 address, stripping any IPv6 scope ID
    /// and rejecting port zero.
    ///
    /// # Errors
    /// Returns [`WireError::ZeroPort`] if `addr.port() == 0`.
    pub fn from_socket_addr(addr: SocketAddr) -> Result<Self, WireError> {
        match addr {
            SocketAddr::V4(v4) => Self::ipv4(*v4.ip(), v4.port()),
            SocketAddr::V6(v6) => Self::ipv6(*v6.ip(), v6.port()),
        }
    }

    /// Parses a host string (IPv4 literal, bare or bracketed IPv6 literal without
    /// scope ID, or ASCII/Unicode DNS domain) and port into a [`NowhereAddress`].
    ///
    /// # Errors
    /// Returns [`WireError::ZeroPort`] if `port == 0`,
    /// [`WireError::Ipv6ScopeIdUnsupported`] if `host` contains `%`, or
    /// [`WireError::InvalidDomain`] if `host` is neither a valid IP nor domain.
    pub fn from_host_port(host: &str, port: u16) -> Result<Self, WireError> {
        let nz_port = NonZeroU16::new(port).ok_or(WireError::ZeroPort)?;
        if host.contains('%') {
            return Err(WireError::Ipv6ScopeIdUnsupported);
        }
        if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let ipv6 = inner
                .parse::<Ipv6Addr>()
                .map_err(|_| WireError::InvalidDomain)?;
            return Ok(Self::Ipv6(ipv6, nz_port));
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(match ip {
                IpAddr::V4(v4) => Self::Ipv4(v4, nz_port),
                IpAddr::V6(v6) => Self::Ipv6(v6, nz_port),
            });
        }
        Ok(Self::Domain(NowhereDomain::new(host)?, nz_port))
    }

    /// Returns the nonzero port value as `u16`.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.non_zero_port().get()
    }

    /// Returns the nonzero port value as [`NonZeroU16`].
    #[must_use]
    pub const fn non_zero_port(&self) -> NonZeroU16 {
        match self {
            Self::Ipv4(_, port) | Self::Domain(_, port) | Self::Ipv6(_, port) => *port,
        }
    }

    /// Converts IPv4/IPv6 variants directly to [`SocketAddr`], returning `None`
    /// for domain addresses.
    #[must_use]
    pub const fn to_socket_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Ipv4(ip, port) => Some(SocketAddr::V4(SocketAddrV4::new(*ip, port.get()))),
            Self::Ipv6(ip, port) => Some(SocketAddr::V6(SocketAddrV6::new(*ip, port.get(), 0, 0))),
            Self::Domain(_, _) => None,
        }
    }

    /// Exact encoded byte length on the wire (`7`, `4 + domain.len()`, or `19`).
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        match self {
            Self::Ipv4(_, _) => 7,
            Self::Domain(domain, _) => 4 + domain.len(),
            Self::Ipv6(_, _) => 19,
        }
    }

    /// Appends the big-endian wire representation to `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.reserve(self.encoded_len());
        match self {
            Self::Ipv4(ip, port) => {
                out.push(ADDRESS_TYPE_IPV4);
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&port.get().to_be_bytes());
            }
            Self::Domain(domain, port) => {
                let bytes = domain.as_bytes();
                let len_byte = u8::try_from(bytes.len()).unwrap_or(u8::MAX);
                out.push(ADDRESS_TYPE_DOMAIN);
                out.push(len_byte);
                out.extend_from_slice(bytes);
                out.extend_from_slice(&port.get().to_be_bytes());
            }
            Self::Ipv6(ip, port) => {
                out.push(ADDRESS_TYPE_IPV6);
                out.extend_from_slice(&ip.octets());
                out.extend_from_slice(&port.get().to_be_bytes());
            }
        }
    }

    /// Appends the big-endian wire representation to a [`BytesMut`].
    pub fn encode_into_buf(&self, out: &mut BytesMut) {
        out.reserve(self.encoded_len());
        match self {
            Self::Ipv4(ip, port) => {
                out.put_u8(ADDRESS_TYPE_IPV4);
                out.put_slice(&ip.octets());
                out.put_slice(&port.get().to_be_bytes());
            }
            Self::Domain(domain, port) => {
                let bytes = domain.as_bytes();
                let len_byte = u8::try_from(bytes.len()).unwrap_or(u8::MAX);
                out.put_u8(ADDRESS_TYPE_DOMAIN);
                out.put_u8(len_byte);
                out.put_slice(bytes);
                out.put_slice(&port.get().to_be_bytes());
            }
            Self::Ipv6(ip, port) => {
                out.put_u8(ADDRESS_TYPE_IPV6);
                out.put_slice(&ip.octets());
                out.put_slice(&port.get().to_be_bytes());
            }
        }
    }

    /// Encodes the address into a newly allocated byte vector.
    #[must_use]
    pub fn encode_to_vec(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.encode_into(&mut out);
        out
    }

    /// Decodes an address from the prefix of `buf`, returning `(address, consumed_bytes)`.
    ///
    /// # Errors
    /// Returns [`WireError::Incomplete`] when more bytes are required, or a
    /// specific validation error for unknown type, invalid domain, or zero port.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), WireError> {
        let Some(&type_byte) = buf.first() else {
            return Err(WireError::Incomplete);
        };
        match type_byte {
            ADDRESS_TYPE_IPV4 => {
                if buf.len() < 7 {
                    return Err(WireError::Incomplete);
                }
                let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
                let raw_port = u16::from_be_bytes([buf[5], buf[6]]);
                let port = NonZeroU16::new(raw_port).ok_or(WireError::ZeroPort)?;
                Ok((Self::Ipv4(ip, port), 7))
            }
            ADDRESS_TYPE_DOMAIN => {
                let Some(&len_byte) = buf.get(1) else {
                    return Err(WireError::Incomplete);
                };
                let name_len = usize::from(len_byte);
                if name_len == 0 || name_len > MAX_DOMAIN_LEN {
                    return Err(WireError::InvalidDomain);
                }
                let total = 4 + name_len;
                if buf.len() < total {
                    return Err(WireError::Incomplete);
                }
                let domain = NowhereDomain::from_wire_bytes(&buf[2..2 + name_len])?;
                let raw_port = u16::from_be_bytes([buf[2 + name_len], buf[3 + name_len]]);
                let port = NonZeroU16::new(raw_port).ok_or(WireError::ZeroPort)?;
                Ok((Self::Domain(domain, port), total))
            }
            ADDRESS_TYPE_IPV6 => {
                if buf.len() < 19 {
                    return Err(WireError::Incomplete);
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[1..17]);
                let ip = Ipv6Addr::from(octets);
                let raw_port = u16::from_be_bytes([buf[17], buf[18]]);
                let port = NonZeroU16::new(raw_port).ok_or(WireError::ZeroPort)?;
                Ok((Self::Ipv6(ip, port), 19))
            }
            other => Err(WireError::InvalidAddressType(other)),
        }
    }
}

impl fmt::Display for NowhereAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ipv4(ip, port) => write!(f, "{ip}:{port}"),
            Self::Domain(domain, port) => write!(f, "{domain}:{port}"),
            Self::Ipv6(ip, port) => write!(f, "[{ip}]:{port}"),
        }
    }
}

/// Carrier-independent NW3 Flow setup request (`TCP` with target address, or `UDP`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Request {
    /// `0x00 || Address`.
    Tcp(NowhereAddress),
    /// `0x01`.
    Udp,
}

impl Request {
    /// Returns the `FlowStart` kind of this request.
    #[must_use]
    pub const fn flow_start(&self) -> FlowStart {
        match self {
            Self::Tcp(_) => FlowStart::Tcp,
            Self::Udp => FlowStart::Udp,
        }
    }

    /// Encoded wire byte length of the request.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        match self {
            Self::Tcp(addr) => 1 + addr.encoded_len(),
            Self::Udp => 1,
        }
    }

    /// Appends the encoded request to `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.reserve(self.encoded_len());
        match self {
            Self::Tcp(addr) => {
                out.push(FlowStart::Tcp.encode());
                addr.encode_into(out);
            }
            Self::Udp => {
                out.push(FlowStart::Udp.encode());
            }
        }
    }

    /// Appends the encoded request to a [`BytesMut`].
    pub fn encode_into_buf(&self, out: &mut BytesMut) {
        out.reserve(self.encoded_len());
        match self {
            Self::Tcp(addr) => {
                out.put_u8(FlowStart::Tcp.encode());
                addr.encode_into_buf(out);
            }
            Self::Udp => {
                out.put_u8(FlowStart::Udp.encode());
            }
        }
    }

    /// Encodes the request into a newly allocated byte vector.
    #[must_use]
    pub fn encode_to_vec(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.encode_into(&mut out);
        out
    }

    /// Decodes a request from the prefix of `buf`, returning `(request, consumed_bytes)`.
    ///
    /// Reserved bits 7..=1 of the leading `FlowStart` byte are ignored per specification.
    ///
    /// # Errors
    /// Returns [`WireError::Incomplete`] when more bytes are required, or an
    /// address validation error when a TCP target address is malformed.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), WireError> {
        let Some(&first) = buf.first() else {
            return Err(WireError::Incomplete);
        };
        match FlowStart::decode(first) {
            FlowStart::Tcp => {
                let (addr, addr_len) = NowhereAddress::decode(&buf[1..])?;
                Ok((Self::Tcp(addr), 1 + addr_len))
            }
            FlowStart::Udp => Ok((Self::Udp, 1)),
        }
    }
}

/// One-byte Flow setup outcome (`0x00..=0x04`).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum SetupResult {
    /// `0x00`: TCP target connected or UDP outlet available.
    Ready = 0x00,
    /// `0x01`: Missing, invalid, or incomplete Request.
    InvalidRequest = 0x01,
    /// `0x02`: Flow admission capacity exhausted.
    FlowLimit = 0x02,
    /// `0x03`: Target or outlet setup failed.
    DialFailed = 0x03,
    /// `0x04`: Local setup failure (including missing QUIC DATAGRAM support for UDP).
    InternalError = 0x04,
}

impl SetupResult {
    /// Encodes `SetupResult` as its single wire byte.
    #[must_use]
    pub const fn encode(self) -> u8 {
        self as u8
    }

    /// Decodes `SetupResult` from a single wire byte.
    ///
    /// # Errors
    /// Returns [`WireError::InvalidSetupResult`] for values outside `0x00..=0x04`.
    pub const fn decode(byte: u8) -> Result<Self, WireError> {
        match byte {
            0x00 => Ok(Self::Ready),
            0x01 => Ok(Self::InvalidRequest),
            0x02 => Ok(Self::FlowLimit),
            0x03 => Ok(Self::DialFailed),
            0x04 => Ok(Self::InternalError),
            other => Err(WireError::InvalidSetupResult(other)),
        }
    }

    /// Returns `true` when `self == Self::Ready`.
    #[must_use]
    pub const fn is_ready(self) -> bool {
        matches!(self, Self::Ready)
    }
}

/// One-byte Egress registration outcome (`0x00..=0x01`).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum RegistrationResult {
    /// `0x00`: Portal accepts the Egress registration.
    Accepted = 0x00,
    /// `0x01`: Portal pending TLS registration capacity is full.
    Busy = 0x01,
}

impl RegistrationResult {
    /// Encodes `RegistrationResult` as its single wire byte.
    #[must_use]
    pub const fn encode(self) -> u8 {
        self as u8
    }

    /// Decodes `RegistrationResult` from a single wire byte.
    ///
    /// # Errors
    /// Returns [`WireError::InvalidRegistrationResult`] for values outside `0x00..=0x01`.
    pub const fn decode(byte: u8) -> Result<Self, WireError> {
        match byte {
            0x00 => Ok(Self::Accepted),
            0x01 => Ok(Self::Busy),
            other => Err(WireError::InvalidRegistrationResult(other)),
        }
    }
}
