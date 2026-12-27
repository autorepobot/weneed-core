// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use weneed_routing_core::{Destination, Host};

pub const MAX_MUX_META_LEN: usize = 512;
pub const MAX_MUX_TCP_CHUNK: usize = 8192;
pub const MAX_MUX_UDP_PAYLOAD: usize = 65_535;
pub const MAX_SUBSTREAMS_PER_WORKER: u32 = 256;
pub const CONTROL_SESSION_ID: u16 = 1;
pub const CONTROL_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);
pub const BRIDGE_CONTROL_INACTIVITY_TIMEOUT: Duration = Duration::from_secs(60);
pub const BRIDGE_POST_CONTROL_GRACE_MAX: Duration = Duration::from_hours(24);

pub const MUX_OPT_DATA: u8 = 0x01;
pub const MUX_OPT_ERROR: u8 = 0x02;

/// Wire errors when encoding/decoding `Mux.Cool` frames or `xray.app.reverse.Control`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReverseWireError {
    UnexpectedEof,
    MetaLengthOutOfRange(usize),
    InvalidStatus(u8),
    InvalidNetwork(u8),
    InvalidAddressType(u8),
    EmptyDomain,
    MissingTarget,
    UnexpectedTarget,
    UnpairedEndpoints,
    TrailingMetadata,
    PayloadTooLarge(usize),
    InvalidControlState(u64),
    MalformedProtobuf(&'static str),
    Io(io::ErrorKind),
}

impl fmt::Display for ReverseWireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "vlessReverse wire error: {self:?}")
    }
}

impl std::error::Error for ReverseWireError {}

impl From<io::Error> for ReverseWireError {
    fn from(err: io::Error) -> Self {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            Self::UnexpectedEof
        } else {
            Self::Io(err.kind())
        }
    }
}

/// `Mux.Cool` frame status (`1..=4`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MuxStatus {
    New = 1,
    Keep = 2,
    End = 3,
    KeepAlive = 4,
}

impl MuxStatus {
    /// Decodes a `Mux.Cool` wire status byte (`1..=4`).
    ///
    /// # Errors
    /// Returns [`ReverseWireError::InvalidStatus`] if `v` is not a valid `MuxStatus` discriminant.
    pub fn from_wire(v: u8) -> Result<Self, ReverseWireError> {
        match v {
            1 => Ok(Self::New),
            2 => Ok(Self::Keep),
            3 => Ok(Self::End),
            4 => Ok(Self::KeepAlive),
            other => Err(ReverseWireError::InvalidStatus(other)),
        }
    }
}

/// `Mux.Cool` network byte (`1 = TCP`, `2 = UDP`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MuxNet {
    Tcp = 1,
    Udp = 2,
}

impl MuxNet {
    /// Decodes a `Mux.Cool` wire network byte (`1 = TCP`, `2 = UDP`).
    ///
    /// # Errors
    /// Returns [`ReverseWireError::InvalidNetwork`] if `v` is not a valid network discriminant.
    pub fn from_wire(v: u8) -> Result<Self, ReverseWireError> {
        match v {
            1 => Ok(Self::Tcp),
            2 => Ok(Self::Udp),
            other => Err(ReverseWireError::InvalidNetwork(other)),
        }
    }
}

/// Canonical `Mux.Cool` host address.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MuxAddr {
    Ipv4([u8; 4]),
    Domain(String),
    Ipv6([u8; 16]),
}

impl MuxAddr {
    #[must_use]
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(v4) => Self::Ipv4(v4.octets()),
            IpAddr::V6(v6) => Self::Ipv6(v6.octets()),
        }
    }

    #[must_use]
    pub fn from_host(host: &Host) -> Self {
        match host {
            Host::Ip(ip) => Self::from_ip(*ip),
            Host::Domain(domain) => Self::Domain(domain.as_str().to_owned()),
        }
    }

    /// Converts this `MuxAddr` into a routing [`Host`].
    ///
    /// # Errors
    /// Returns [`ReverseWireError::EmptyDomain`] if a domain address is empty or invalid.
    pub fn to_host(&self) -> Result<Host, ReverseWireError> {
        match self {
            Self::Ipv4(v4) => Ok(Host::Ip(IpAddr::V4(Ipv4Addr::from(*v4)))),
            Self::Ipv6(v6) => Ok(Host::Ip(IpAddr::V6(Ipv6Addr::from(*v6)))),
            Self::Domain(dom) => weneed_routing_core::DomainName::new(dom.clone())
                .map(Host::Domain)
                .map_err(|_| ReverseWireError::EmptyDomain),
        }
    }
}

/// `Mux.Cool` target specification (`[net: u8][port: u16 BE][atype: u8][addr...]`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MuxTarget {
    pub net: MuxNet,
    pub port: u16,
    pub addr: MuxAddr,
}

impl MuxTarget {
    #[must_use]
    pub fn from_destination(dest: &Destination) -> Self {
        let net = match dest.network() {
            weneed_routing_core::Network::Tcp => MuxNet::Tcp,
            weneed_routing_core::Network::Udp => MuxNet::Udp,
        };
        Self {
            net,
            port: dest.port(),
            addr: MuxAddr::from_host(dest.host()),
        }
    }

    #[must_use]
    pub fn reverse_control() -> Self {
        Self {
            net: MuxNet::Udp,
            port: 0,
            addr: MuxAddr::Domain("reverse".to_owned()),
        }
    }

    #[must_use]
    pub fn is_reverse_control(&self) -> bool {
        self.net == MuxNet::Udp
            && self.port == 0
            && matches!(&self.addr, MuxAddr::Domain(d) if d == "reverse")
    }
}

/// Single endpoint inside the optional `Mux.Cool` `New` trailer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MuxEndpoint {
    pub net: MuxNet,
    pub port: u16,
    pub addr: MuxAddr,
}

impl MuxEndpoint {
    #[must_use]
    pub fn from_socket_addr(net: MuxNet, addr: SocketAddr) -> Self {
        Self {
            net,
            port: addr.port(),
            addr: MuxAddr::from_ip(addr.ip()),
        }
    }

    /// Converts this endpoint back to a canonical [`SocketAddr`], returning `None` for
    /// non-IP addresses or the `(0.0.0.0:0 / [::]:0)` unspecified missing-endpoint sentinel.
    #[must_use]
    pub fn to_socket_addr(&self) -> Option<SocketAddr> {
        let ip = match &self.addr {
            MuxAddr::Ipv4(v4) => IpAddr::V4(Ipv4Addr::from(*v4)),
            MuxAddr::Ipv6(v6) => IpAddr::V6(Ipv6Addr::from(*v6)).to_canonical(),
            MuxAddr::Domain(_) => return None,
        };
        if ip.is_unspecified() && self.port == 0 {
            return None;
        }
        Some(SocketAddr::new(ip, self.port))
    }
}

/// Paired `(Source, Local)` metadata carried in a `Mux.Cool` `New` trailer.
///
/// Xray-core enforces a paired invariant: either BOTH `Source` and `Local` are
/// absent (`0x00` or omitted) or BOTH are present with matching `MuxNet`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MuxSourcePair {
    pub source: MuxEndpoint,
    pub local: MuxEndpoint,
}

impl MuxSourcePair {
    #[must_use]
    pub fn paired(
        source: Option<SocketAddr>,
        local: Option<SocketAddr>,
        net: MuxNet,
    ) -> Option<Self> {
        match (source, local) {
            (None, None) => None,
            (Some(src), Some(loc)) => Some(Self {
                source: MuxEndpoint::from_socket_addr(net, src),
                local: MuxEndpoint::from_socket_addr(net, loc),
            }),
            (Some(src), None) => {
                let fallback_ip = match src.ip().to_canonical() {
                    IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                };
                Some(Self {
                    source: MuxEndpoint::from_socket_addr(net, src),
                    local: MuxEndpoint::from_socket_addr(net, SocketAddr::new(fallback_ip, 0)),
                })
            }
            (None, Some(loc)) => {
                let fallback_ip = match loc.ip().to_canonical() {
                    IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                };
                Some(Self {
                    source: MuxEndpoint::from_socket_addr(net, SocketAddr::new(fallback_ip, 0)),
                    local: MuxEndpoint::from_socket_addr(net, loc),
                })
            }
        }
    }

    /// Decodes the preserved `(source, local)` socket addresses from the `Mux.Cool` trailer.
    #[must_use]
    pub fn to_socket_addrs(&self) -> (Option<SocketAddr>, Option<SocketAddr>) {
        (self.source.to_socket_addr(), self.local.to_socket_addr())
    }
}

/// Decoded/encodable `Mux.Cool` frame.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MuxFrame {
    pub session_id: u16,
    pub status: MuxStatus,
    pub opt: u8,
    pub target: Option<MuxTarget>,
    pub endpoints: Option<MuxSourcePair>,
    pub payload: Option<Vec<u8>>,
}

fn take_slice<'a>(
    input: &'a [u8],
    off: &mut usize,
    len: usize,
) -> Result<&'a [u8], ReverseWireError> {
    let end = off
        .checked_add(len)
        .ok_or(ReverseWireError::UnexpectedEof)?;
    let slice = input
        .get(*off..end)
        .ok_or(ReverseWireError::UnexpectedEof)?;
    *off = end;
    Ok(slice)
}

fn take_byte(input: &[u8], off: &mut usize) -> Result<u8, ReverseWireError> {
    let &byte = input.get(*off).ok_or(ReverseWireError::UnexpectedEof)?;
    *off += 1;
    Ok(byte)
}

fn take_u16_be(input: &[u8], off: &mut usize) -> Result<u16, ReverseWireError> {
    let bytes = take_slice(input, off, 2)?;
    let array: [u8; 2] = bytes
        .try_into()
        .map_err(|_| ReverseWireError::UnexpectedEof)?;
    Ok(u16::from_be_bytes(array))
}

pub(super) fn encode_addr_port(out: &mut Vec<u8>, port: u16, addr: &MuxAddr) -> Result<(), ReverseWireError> {
    out.extend_from_slice(&port.to_be_bytes());
    match addr {
        MuxAddr::Ipv4(v4) => {
            out.push(1);
            out.extend_from_slice(v4);
        }
        MuxAddr::Domain(dom) => {
            let bytes = dom.as_bytes();
            let Ok(len) = u8::try_from(bytes.len()) else {
                return Err(ReverseWireError::EmptyDomain);
            };
            if len == 0 {
                return Err(ReverseWireError::EmptyDomain);
            }
            out.push(2);
            out.push(len);
            out.extend_from_slice(bytes);
        }
        MuxAddr::Ipv6(v6) => {
            out.push(3);
            out.extend_from_slice(v6);
        }
    }
    Ok(())
}

pub(super) fn decode_addr_port(input: &[u8], off: &mut usize) -> Result<(u16, MuxAddr), ReverseWireError> {
    let port = take_u16_be(input, off)?;
    let atype = take_byte(input, off)?;
    let addr = match atype {
        1 => {
            let v4: [u8; 4] = take_slice(input, off, 4)?
                .try_into()
                .map_err(|_| ReverseWireError::UnexpectedEof)?;
            MuxAddr::Ipv4(v4)
        }
        2 => {
            let len = usize::from(take_byte(input, off)?);
            if len == 0 {
                return Err(ReverseWireError::EmptyDomain);
            }
            let domain_bytes = take_slice(input, off, len)?;
            let domain = String::from_utf8(domain_bytes.to_vec())
                .map_err(|_| ReverseWireError::EmptyDomain)?;
            MuxAddr::Domain(domain)
        }
        3 => {
            let v6: [u8; 16] = take_slice(input, off, 16)?
                .try_into()
                .map_err(|_| ReverseWireError::UnexpectedEof)?;
            MuxAddr::Ipv6(v6)
        }
        other => return Err(ReverseWireError::InvalidAddressType(other)),
    };
    Ok((port, addr))
}

/// Encodes one `Mux.Cool` frame (metadata + optional length-prefixed payload).
///
/// # Errors
/// Returns a [`ReverseWireError`] if the frame target, endpoints, metadata length, or payload length violate `Mux.Cool` bounds.
pub fn encode_mux_frame(frame: &MuxFrame) -> Result<Vec<u8>, ReverseWireError> {
    let mut meta = Vec::with_capacity(64);
    meta.extend_from_slice(&frame.session_id.to_be_bytes());
    meta.push(frame.status as u8);
    let mut opt = frame.opt & !MUX_OPT_DATA;
    if frame.payload.is_some() {
        opt |= MUX_OPT_DATA;
    }
    meta.push(opt);

    match frame.status {
        MuxStatus::New => {
            let target = frame.target.as_ref().ok_or(ReverseWireError::MissingTarget)?;
            meta.push(target.net as u8);
            encode_addr_port(&mut meta, target.port, &target.addr)?;
            if let Some(pair) = &frame.endpoints {
                if pair.source.net != pair.local.net {
                    return Err(ReverseWireError::UnpairedEndpoints);
                }
                meta.push(pair.source.net as u8);
                encode_addr_port(&mut meta, pair.source.port, &pair.source.addr)?;
                meta.push(pair.local.net as u8);
                encode_addr_port(&mut meta, pair.local.port, &pair.local.addr)?;
            }
        }
        MuxStatus::Keep => {
            if frame.endpoints.is_some() {
                return Err(ReverseWireError::UnpairedEndpoints);
            }
            if let Some(target) = &frame.target {
                meta.push(target.net as u8);
                encode_addr_port(&mut meta, target.port, &target.addr)?;
            }
        }
        MuxStatus::End | MuxStatus::KeepAlive => {
            if frame.target.is_some() || frame.endpoints.is_some() {
                return Err(ReverseWireError::UnexpectedTarget);
            }
        }
    }

    if !(4..=MAX_MUX_META_LEN).contains(&meta.len()) {
        return Err(ReverseWireError::MetaLengthOutOfRange(meta.len()));
    }
    let meta_len_u16 =
        u16::try_from(meta.len()).map_err(|_| ReverseWireError::MetaLengthOutOfRange(meta.len()))?;

    let payload_len = if let Some(payload) = &frame.payload {
        if payload.len() > MAX_MUX_UDP_PAYLOAD {
            return Err(ReverseWireError::PayloadTooLarge(payload.len()));
        }
        payload.len()
    } else {
        0
    };

    let mut out = Vec::with_capacity(2 + meta.len() + if frame.payload.is_some() { 2 + payload_len } else { 0 });
    out.extend_from_slice(&meta_len_u16.to_be_bytes());
    out.extend_from_slice(&meta);
    if let Some(payload) = &frame.payload {
        let payload_len_u16 = u16::try_from(payload.len())
            .map_err(|_| ReverseWireError::PayloadTooLarge(payload.len()))?;
        out.extend_from_slice(&payload_len_u16.to_be_bytes());
        out.extend_from_slice(payload);
    }
    Ok(out)
}

/// Decodes one `Mux.Cool` frame from an in-memory buffer, returning `(frame, bytes_consumed)`.
///
/// # Errors
/// Returns a [`ReverseWireError`] if the buffer is truncated or contains malformed `Mux.Cool` metadata.
pub fn decode_mux_frame(input: &[u8]) -> Result<(MuxFrame, usize), ReverseWireError> {
    let mut cursor = 0usize;
    let meta_len = usize::from(take_u16_be(input, &mut cursor)?);
    if !(4..=MAX_MUX_META_LEN).contains(&meta_len) {
        return Err(ReverseWireError::MetaLengthOutOfRange(meta_len));
    }
    let meta = take_slice(input, &mut cursor, meta_len)?;
    let mut frame = decode_mux_metadata(meta)?;
    if frame.opt & MUX_OPT_DATA != 0 {
        let plen = usize::from(take_u16_be(input, &mut cursor)?);
        let payload = take_slice(input, &mut cursor, plen)?;
        frame.payload = Some(payload.to_vec());
    }
    Ok((frame, cursor))
}

pub(super) fn decode_mux_metadata(meta: &[u8]) -> Result<MuxFrame, ReverseWireError> {
    if meta.len() < 4 {
        return Err(ReverseWireError::MetaLengthOutOfRange(meta.len()));
    }
    let mut off = 0usize;
    let session_id = take_u16_be(meta, &mut off)?;
    let status = MuxStatus::from_wire(take_byte(meta, &mut off)?)?;
    let opt = take_byte(meta, &mut off)?;

    let (target, endpoints) = match status {
        MuxStatus::New => {
            if off >= meta.len() {
                return Err(ReverseWireError::MissingTarget);
            }
            let net = MuxNet::from_wire(take_byte(meta, &mut off)?)?;
            let (port, addr) = decode_addr_port(meta, &mut off)?;
            let target = MuxTarget { net, port, addr };
            let endpoints = if off < meta.len() {
                let src_net_byte = take_byte(meta, &mut off)?;
                let source = if src_net_byte == 0 {
                    None
                } else {
                    let snet = MuxNet::from_wire(src_net_byte)?;
                    let (port, addr) = decode_addr_port(meta, &mut off)?;
                    Some(MuxEndpoint {
                        net: snet,
                        port,
                        addr,
                    })
                };
                if off >= meta.len() {
                    return Err(ReverseWireError::UnpairedEndpoints);
                }
                let loc_net_byte = take_byte(meta, &mut off)?;
                let local = if loc_net_byte == 0 {
                    None
                } else {
                    let lnet = MuxNet::from_wire(loc_net_byte)?;
                    let (port, addr) = decode_addr_port(meta, &mut off)?;
                    Some(MuxEndpoint {
                        net: lnet,
                        port,
                        addr,
                    })
                };
                if off != meta.len() {
                    return Err(ReverseWireError::TrailingMetadata);
                }
                match (source, local) {
                    (None, None) => None,
                    (Some(source), Some(local)) if source.net == local.net => {
                        Some(MuxSourcePair { source, local })
                    }
                    _ => return Err(ReverseWireError::UnpairedEndpoints),
                }
            } else {
                None
            };
            (Some(target), endpoints)
        }
        MuxStatus::Keep => {
            let target = if off < meta.len() {
                let net = MuxNet::from_wire(take_byte(meta, &mut off)?)?;
                let (port, addr) = decode_addr_port(meta, &mut off)?;
                if off != meta.len() {
                    return Err(ReverseWireError::TrailingMetadata);
                }
                Some(MuxTarget { net, port, addr })
            } else {
                None
            };
            (target, None)
        }
        MuxStatus::End | MuxStatus::KeepAlive => {
            if off != meta.len() {
                return Err(ReverseWireError::TrailingMetadata);
            }
            (None, None)
        }
    };

    Ok(MuxFrame {
        session_id,
        status,
        opt,
        target,
        endpoints,
        payload: None,
    })
}

/// Splits a TCP application slice into `Keep` frames each at most `MAX_MUX_TCP_CHUNK` (8192) bytes.
///
/// # Errors
/// Returns a [`ReverseWireError`] if encoding any `Mux.Cool` chunk frame fails.
pub fn encode_tcp_data_chunks(session_id: u16, data: &[u8]) -> Result<Vec<u8>, ReverseWireError> {
    let mut out = Vec::with_capacity(data.len() + 64);
    for chunk_data in data.chunks(MAX_MUX_TCP_CHUNK) {
        let chunk = encode_mux_frame(&MuxFrame {
            session_id,
            status: MuxStatus::Keep,
            opt: MUX_OPT_DATA,
            target: None,
            endpoints: None,
            payload: Some(chunk_data.to_vec()),
        })?;
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// `xray.app.reverse.Control.State` enum.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlState {
    Active = 0,
    Drain = 1,
}

/// `xray.app.reverse.Control` Protobuf payload.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ControlMessage {
    pub state: ControlState,
    pub random: Vec<u8>,
}

/// Encodes `xray.app.reverse.Control` with field `1` (`state`) and mandatory
/// field `99` (`[0x9a, 0x06]`, `1..=64` CSPRNG bytes).
///
/// # Errors
/// Returns [`ReverseWireError::Io`] if the system CSPRNG fails.
pub fn encode_control_message(state: ControlState) -> Result<Vec<u8>, ReverseWireError> {
    let rng = SystemRandom::new();
    let mut len_seed = [0u8; 1];
    rng.fill(&mut len_seed)
        .map_err(|_| ReverseWireError::Io(io::ErrorKind::Other))?;
    // 256 is an exact multiple of 64 -> uniform in 1..=64 with zero modulo bias.
    let random_len_u8 = (len_seed[0] % 64) + 1;
    let random_len = usize::from(random_len_u8);
    let mut random = vec![0u8; random_len];
    rng.fill(&mut random)
        .map_err(|_| ReverseWireError::Io(io::ErrorKind::Other))?;

    let mut out = Vec::with_capacity(5 + random_len);
    out.push(0x08);
    out.push(state as u8);
    // field 99 wire type 2 (length-delimited): (99 << 3) | 2 = 794 = 0x9a, 0x06
    out.push(0x9a);
    out.push(0x06);
    out.push(random_len_u8);
    out.extend_from_slice(&random);
    Ok(out)
}

pub(super) fn decode_varint(bytes: &[u8], off: &mut usize) -> Result<u64, ReverseWireError> {
    let mut val = 0u64;
    let mut shift = 0u32;
    while let Some(&b) = bytes.get(*off) {
        *off += 1;
        if shift == 63 && b > 1 {
            return Err(ReverseWireError::MalformedProtobuf("varint overflow"));
        }
        val |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Ok(val);
        }
        shift += 7;
        if shift >= 64 {
            return Err(ReverseWireError::MalformedProtobuf("varint overflow"));
        }
    }
    Err(ReverseWireError::UnexpectedEof)
}

/// Decodes `xray.app.reverse.Control` Protobuf payload.
///
/// # Errors
/// Returns a [`ReverseWireError`] if the Protobuf wire encoding is truncated, malformed, or carries an unknown state.
pub fn decode_control_message(bytes: &[u8]) -> Result<ControlMessage, ReverseWireError> {
    let mut off = 0usize;
    let mut state = ControlState::Active;
    let mut random = Vec::new();
    while off < bytes.len() {
        let tag = decode_varint(bytes, &mut off)?;
        let field = tag >> 3;
        let wire_type = tag & 0x07;
        match (field, wire_type) {
            (1, 0) => {
                let raw = decode_varint(bytes, &mut off)?;
                state = match raw {
                    0 => ControlState::Active,
                    1 => ControlState::Drain,
                    other => return Err(ReverseWireError::InvalidControlState(other)),
                };
            }
            (99, 2) => {
                let len = usize::try_from(decode_varint(bytes, &mut off)?)
                    .map_err(|_| ReverseWireError::MalformedProtobuf("invalid random field"))?;
                if len > 1024 {
                    return Err(ReverseWireError::MalformedProtobuf("invalid random field"));
                }
                let slice = take_slice(bytes, &mut off, len)
                    .map_err(|_| ReverseWireError::MalformedProtobuf("invalid random field"))?;
                random = slice.to_vec();
            }
            (_, 0) => {
                let _ = decode_varint(bytes, &mut off)?;
            }
            (_, 1) => {
                let _ = take_slice(bytes, &mut off, 8)?;
            }
            (_, 2) => {
                let len = usize::try_from(decode_varint(bytes, &mut off)?)
                    .map_err(|_| ReverseWireError::UnexpectedEof)?;
                let _ = take_slice(bytes, &mut off, len)?;
            }
            (_, 5) => {
                let _ = take_slice(bytes, &mut off, 4)?;
            }
            _ => return Err(ReverseWireError::MalformedProtobuf("unsupported wire type")),
        }
    }
    Ok(ControlMessage { state, random })
}

// ---------------------------------------------------------------------------
// Four-state worker pool ledger and layered drain deadlines
// ---------------------------------------------------------------------------

#[cfg(test)]
mod source_local_endpoint_tests {
    use super::*;

    #[test]
    fn mux_source_pair_roundtrips_source_and_local_and_filters_sentinels() {
        let src: SocketAddr = "198.51.100.7:54321".parse().unwrap();
        let loc: SocketAddr = "203.0.113.9:8443".parse().unwrap();
        let pair = MuxSourcePair::paired(Some(src), Some(loc), MuxNet::Tcp).unwrap();
        assert_eq!(pair.to_socket_addrs(), (Some(src), Some(loc)));

        let only_src = MuxSourcePair::paired(Some(src), None, MuxNet::Udp).unwrap();
        assert_eq!(only_src.to_socket_addrs(), (Some(src), None));

        let only_loc = MuxSourcePair::paired(None, Some(loc), MuxNet::Tcp).unwrap();
        assert_eq!(only_loc.to_socket_addrs(), (None, Some(loc)));

        // IPv4-mapped IPv6 canonicalizes to IPv4.
        let mapped_v6: SocketAddr = "[::ffff:198.51.100.9]:4433".parse().unwrap();
        let ep = MuxEndpoint::from_socket_addr(MuxNet::Tcp, mapped_v6);
        assert_eq!(ep.to_socket_addr(), Some("198.51.100.9:4433".parse().unwrap()));

        // Negative: Domain address and (0.0.0.0:0) sentinel yield None.
        let dom_ep = MuxEndpoint {
            net: MuxNet::Tcp,
            port: 80,
            addr: MuxAddr::Domain("example.com".to_owned()),
        };
        assert_eq!(dom_ep.to_socket_addr(), None);
        let zero_ep = MuxEndpoint::from_socket_addr(MuxNet::Tcp, "0.0.0.0:0".parse().unwrap());
        assert_eq!(zero_ep.to_socket_addr(), None);
    }
}

#[cfg(test)]
mod control_varint_overflow_tests {
    use super::{decode_control_message, decode_varint};

    #[test]
    fn rejects_tenth_byte_varint_overflow() {
        let state_frame: [u8; 11] = [
            0x08, 0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02,
        ];
        assert!(
            decode_control_message(&state_frame).is_err(),
            "protobuf varint must reject tenth byte overflow"
        );
        {
            let mut offset: usize = 0;
            let overflow_zero: [u8; 10] =
                [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
            assert!(
                decode_varint(&overflow_zero, &mut offset).is_err(),
                "protobuf varint must reject tenth byte overflow"
            );
        }
        let random_len_frame: [u8; 13] = [
            0x9A, 0x06, 0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02, 0xAA,
        ];
        assert!(
            decode_control_message(&random_len_frame).is_err(),
            "protobuf varint must reject tenth byte overflow"
        );
    }

    #[test]
    fn accepts_valid_varints_and_rejects_invalid_frames() {
        {
            let mut offset: usize = 0;
            let max_wire: [u8; 10] = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01];
            assert!(
                decode_varint(&max_wire, &mut offset) == Ok(u64::MAX),
                "max u64 varint value check"
            );
            assert!(offset == 10, "max u64 varint length check");
        }
        {
            let mut offset: usize = 0;
            let canonical_value: [u8; 2] = [0x96, 0x01];
            assert!(
                decode_varint(&canonical_value, &mut offset) == Ok(150),
                "canonical 150 varint value check"
            );
            assert!(offset == 2, "canonical 150 varint length check");
        }
        {
            let mut offset: usize = 0;
            let overlong_zero: [u8; 10] =
                [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00];
            assert!(
                decode_varint(&overlong_zero, &mut offset) == Ok(0),
                "non-minimal zero varint value check"
            );
            assert!(offset == 10, "non-minimal zero varint length check");
        }
        {
            let mut offset: usize = 0;
            let long_chain: [u8; 11] = [
                0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00,
            ];
            assert!(
                decode_varint(&long_chain, &mut offset).is_err(),
                "eleven byte chain rejection check"
            );
        }
        {
            let mut offset: usize = 0;
            let partial_byte: [u8; 1] = [0x80];
            assert!(
                decode_varint(&partial_byte, &mut offset).is_err(),
                "truncated continuation rejection check"
            );
        }
        assert!(
            decode_control_message(&[0x08, 0x00]).is_ok(),
            "active control decode check"
        );
        assert!(
            decode_control_message(&[0x08, 0x01]).is_ok(),
            "drain control decode check"
        );
        assert!(
            decode_control_message(&[0x08, 0x02]).is_err(),
            "unknown state rejection check"
        );
        assert!(
            decode_control_message(&[0x0F, 0x00]).is_err(),
            "wire type rejection check"
        );
        assert!(
            decode_control_message(&[0x9A, 0x06, 0x05, 0x01]).is_err(),
            "truncated field 99 rejection check"
        );
    }
}
