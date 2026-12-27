// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Hysteria 2 HTTP/3 `/auth`, Brutal negotiation, TCP `0x401`, and UDP datagram framing.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use weneed_routing_core::{Destination, DomainName, Host, Network};

pub const FRAME_TYPE_TCP_REQUEST: u64 = 0x401;
pub const CLOSE_ERR_CODE_OK: u32 = 0x100;
pub const AUTH_PATH: &str = "/auth";
pub const AUTH_RESPONSE_STATUS: u16 = 233;
pub const HEADER_AUTH: &str = "hysteria-auth";
pub const HEADER_CC_RX: &str = "hysteria-cc-rx";
pub const HEADER_UDP: &str = "hysteria-udp";
pub const HEADER_PADDING: &str = "hysteria-padding";

pub const DEFAULT_MAX_DATAGRAM_FRAME_SIZE: usize = 1200;
pub const MAX_MESSAGE_LENGTH: usize = 2048;
pub const MAX_PADDING_LENGTH: usize = 4096;
pub const MAX_UDP_PAYLOAD_SIZE: usize = 4096;
const UDP_DEFRAG_TTL: Duration = Duration::from_secs(10);
const MAX_DEFRAG_ENTRIES: usize = 256;

const PADDING_CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

#[must_use]
pub fn random_padding(min_len: usize, max_len: usize) -> Vec<u8> {
    if min_len >= max_len {
        return Vec::new();
    }
    let rng = SystemRandom::new();
    let mut seed = [0u8; 4];
    let _ = rng.fill(&mut seed);
    let len = min_len + (u32::from_be_bytes(seed) as usize % (max_len - min_len));
    let len = len.min(MAX_PADDING_LENGTH);
    let mut raw = vec![0u8; len];
    let _ = rng.fill(&mut raw);
    for b in &mut raw {
        *b = PADDING_CHARS
            .get(usize::from(*b) % PADDING_CHARS.len())
            .copied()
            .unwrap_or(b'a');
    }
    raw
}

#[must_use]
pub fn random_padding_ascii(min_len: usize, max_len: usize) -> String {
    String::from_utf8(random_padding(min_len, max_len)).unwrap_or_default()
}

/// Parses wire `Hysteria-CC-RX` value in **bytes/sec**. `None` means invalid; `Some(0)` means `auto` / BBR.
#[must_use]
pub fn parse_cc_rx_header(raw: Option<&str>) -> Option<u64> {
    let Some(val) = raw else {
        return Some(0);
    };
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
        return Some(0);
    }
    trimmed.parse::<u64>().ok()
}

/// Encodes one RFC 9000 variable-length integer into `out`.
///
/// # Errors
/// Returns [`io::ErrorKind::InvalidInput`] if `value` exceeds the 62-bit QUIC varint maximum.
pub fn write_varint(out: &mut BytesMut, value: u64) -> io::Result<()> {
    if let Ok(v) = u8::try_from(value)
        && v <= 63
    {
        out.put_u8(v);
    } else if let Ok(v) = u16::try_from(value)
        && v <= 16_383
    {
        out.put_u16(v | 0x4000);
    } else if let Ok(v) = u32::try_from(value)
        && v <= 1_073_741_823
    {
        out.put_u32(v | 0x8000_0000);
    } else if value < (1u64 << 62) {
        out.put_u64(value | 0xc000_0000_0000_0000);
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "QUIC varint overflow",
        ));
    }
    Ok(())
}

#[must_use]
pub const fn varint_len(value: u64) -> usize {
    if value <= 63 {
        1
    } else if value <= 16_383 {
        2
    } else if value <= 1_073_741_823 {
        4
    } else {
        8
    }
}

/// Parses one RFC 9000 variable-length integer from `input`, returning `(value, consumed_bytes)`.
///
/// # Errors
/// Returns [`io::ErrorKind::UnexpectedEof`] if `input` contains fewer bytes than the encoded varint length.
pub fn parse_varint(input: &[u8]) -> io::Result<(u64, usize)> {
    let &first = input
        .first()
        .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
    let tag = first >> 6;
    match tag {
        0 => Ok((u64::from(first & 0x3f), 1)),
        1 => {
            let &[b0, b1] = input
                .first_chunk::<2>()
                .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
            Ok((u64::from(u16::from_be_bytes([b0 & 0x3f, b1])), 2))
        }
        2 => {
            let &[b0, b1, b2, b3] = input
                .first_chunk::<4>()
                .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
            Ok((u64::from(u32::from_be_bytes([b0 & 0x3f, b1, b2, b3])), 4))
        }
        _ => {
            let &mut [b0, b1, b2, b3, b4, b5, b6, b7] = &mut input
                .first_chunk::<8>()
                .copied()
                .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
            Ok((
                u64::from_be_bytes([b0 & 0x3f, b1, b2, b3, b4, b5, b6, b7]),
                8,
            ))
        }
    }
}

/// Reads one RFC 9000 variable-length integer from an async reader.
///
/// # Errors
/// Returns an I/O error on EOF or read failure.
pub async fn read_varint<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<u64> {
    let first = reader.read_u8().await?;
    let tag = first >> 6;
    let len = 1usize << tag;
    let mut buf = [0u8; 8];
    buf[0] = first & 0x3f;
    if let Some(tail) = buf.get_mut(1..len)
        && !tail.is_empty()
    {
        reader.read_exact(tail).await?;
    }
    let val = match tag {
        0 => u64::from(buf[0]),
        1 => u64::from(u16::from_be_bytes([buf[0], buf[1]])),
        2 => u64::from(u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]])),
        _ => u64::from_be_bytes(buf),
    };
    Ok(val)
}

async fn discard_exact<R: AsyncRead + Unpin>(reader: &mut R, mut remaining: usize) -> io::Result<()> {
    let mut scratch = [0u8; 512];
    while remaining > 0 {
        let step = remaining.min(scratch.len());
        if let Some(chunk) = scratch.get_mut(..step) {
            reader.read_exact(chunk).await?;
        }
        remaining -= step;
    }
    Ok(())
}

/// Serializes a Hysteria 2 `TCPRequest` (`0x401` frame) into wire bytes.
///
/// # Errors
/// Returns [`io::ErrorKind::InvalidInput`] if `addr` is empty or exceeds [`MAX_MESSAGE_LENGTH`].
pub fn encode_tcp_request(addr: &str) -> io::Result<Bytes> {
    if addr.is_empty() || addr.len() > MAX_MESSAGE_LENGTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Hysteria 2 TCP request address length",
        ));
    }
    let pad = random_padding(64, 256);
    let mut buf = BytesMut::with_capacity(16 + addr.len() + pad.len());
    write_varint(&mut buf, FRAME_TYPE_TCP_REQUEST)?;
    write_varint(&mut buf, addr.len() as u64)?;
    buf.extend_from_slice(addr.as_bytes());
    write_varint(&mut buf, pad.len() as u64)?;
    buf.extend_from_slice(&pad);
    Ok(buf.freeze())
}

/// Reads and validates a Hysteria 2 `TCPRequest` after consuming the leading stream/frame type varint `0x401`.
///
/// # Errors
/// Returns an error on EOF, out-of-bounds lengths, invalid UTF-8, or read failure.
pub async fn read_tcp_request_after_type<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<String> {
    let addr_len = read_varint(reader).await?;
    let addr_len = usize::try_from(addr_len)
        .ok()
        .filter(|&len| len > 0 && len <= MAX_MESSAGE_LENGTH)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Hysteria 2 TCP request address length",
            )
        })?;
    let mut addr_buf = vec![0u8; addr_len];
    reader.read_exact(&mut addr_buf).await?;
    let pad_len = read_varint(reader).await?;
    let pad_len = usize::try_from(pad_len)
        .ok()
        .filter(|&len| len <= MAX_PADDING_LENGTH)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Hysteria 2 TCP request padding length",
            )
        })?;
    if pad_len > 0 {
        discard_exact(reader, pad_len).await?;
    }
    String::from_utf8(addr_buf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 address"))
}

/// Writes a Hysteria 2 `TCPResponse` (`[status][msg_len][msg][pad_len][pad]`).
///
/// # Errors
/// Returns an error on varint encoding or stream write failure.
pub async fn write_tcp_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    ok: bool,
    msg: &str,
) -> io::Result<()> {
    let raw_msg = msg.as_bytes();
    let limit = msg.floor_char_boundary(MAX_MESSAGE_LENGTH);
    let msg_bytes = &raw_msg[..limit];
    let pad = random_padding(64, 256);
    let mut buf = BytesMut::with_capacity(12 + msg_bytes.len() + pad.len());
    buf.put_u8(u8::from(!ok));
    write_varint(&mut buf, msg_bytes.len() as u64)?;
    buf.extend_from_slice(msg_bytes);
    write_varint(&mut buf, pad.len() as u64)?;
    buf.extend_from_slice(&pad);
    writer.write_all(&buf).await
}

/// Reads a Hysteria 2 `TCPResponse` returning `(ok, message)`.
///
/// # Errors
/// Returns an error on EOF, out-of-bounds lengths, or read failure.
pub async fn read_tcp_response<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<(bool, String)> {
    let status = reader.read_u8().await?;
    let msg_len = read_varint(reader).await?;
    let msg_len = usize::try_from(msg_len)
        .ok()
        .filter(|&len| len <= MAX_MESSAGE_LENGTH)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Hysteria 2 TCP response message length",
            )
        })?;
    let mut msg_buf = vec![0u8; msg_len];
    if !msg_buf.is_empty() {
        reader.read_exact(&mut msg_buf).await?;
    }
    let pad_len = read_varint(reader).await?;
    let pad_len = usize::try_from(pad_len)
        .ok()
        .filter(|&len| len <= MAX_PADDING_LENGTH)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Hysteria 2 TCP response padding length",
            )
        })?;
    if pad_len > 0 {
        discard_exact(reader, pad_len).await?;
    }
    let msg = String::from_utf8_lossy(&msg_buf).into_owned();
    Ok((status == 0, msg))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UdpDatagramFrame {
    pub session_id: u32,
    pub packet_id: u16,
    pub frag_id: u8,
    pub frag_count: u8,
    pub addr: String,
    pub data: Bytes,
}

impl UdpDatagramFrame {
    #[must_use]
    pub fn header_size(addr_len: usize) -> usize {
        8 + varint_len(addr_len as u64) + addr_len
    }

    /// Encodes this UDP datagram frame into Hysteria 2 wire bytes.
    ///
    /// # Errors
    /// Returns [`io::ErrorKind::InvalidInput`] if `addr` is empty or exceeds [`MAX_MESSAGE_LENGTH`].
    pub fn encode(&self) -> io::Result<Bytes> {
        if self.addr.is_empty() || self.addr.len() > MAX_MESSAGE_LENGTH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Hysteria 2 UDP address length",
            ));
        }
        let mut buf = BytesMut::with_capacity(Self::header_size(self.addr.len()) + self.data.len());
        buf.put_u32(self.session_id);
        buf.put_u16(self.packet_id);
        buf.put_u8(self.frag_id);
        buf.put_u8(self.frag_count);
        write_varint(&mut buf, self.addr.len() as u64)?;
        buf.extend_from_slice(self.addr.as_bytes());
        buf.extend_from_slice(&self.data);
        Ok(buf.freeze())
    }

    /// Decodes one Hysteria 2 UDP datagram frame from wire bytes.
    ///
    /// # Errors
    /// Returns an error if the datagram is truncated, has an invalid address length, or invalid UTF-8.
    pub fn decode(raw: &[u8]) -> io::Result<Self> {
        let (&[s0, s1, s2, s3, p0, p1, frag_id, frag_count], after_header) = raw
            .split_first_chunk::<8>()
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
        let session_id = u32::from_be_bytes([s0, s1, s2, s3]);
        let packet_id = u16::from_be_bytes([p0, p1]);
        let (addr_len, vlen) = parse_varint(after_header)?;
        let addr_len = usize::try_from(addr_len)
            .ok()
            .filter(|&len| len > 0 && len <= MAX_MESSAGE_LENGTH)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid Hysteria 2 UDP address length",
                )
            })?;
        let rest = after_header
            .get(vlen..)
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
        let (addr_bytes, payload_bytes) = rest
            .split_at_checked(addr_len)
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
        let addr = String::from_utf8(addr_bytes.to_vec())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UDP UTF-8 addr"))?;
        let data = Bytes::copy_from_slice(payload_bytes);
        Ok(Self {
            session_id,
            packet_id,
            frag_id,
            frag_count,
            addr,
            data,
        })
    }
}

/// Fragments one logical UDP datagram across one or more Hysteria 2 QUIC DATAGRAM frames.
///
/// # Errors
/// Returns [`io::ErrorKind::InvalidInput`] if the payload exceeds 4096 bytes, `max_datagram_size` is too small, or fragmentation exceeds 255 parts.
pub fn encode_fragmented_udp(
    session_id: u32,
    packet_id: u16,
    addr: &str,
    payload: &[u8],
    max_datagram_size: usize,
) -> io::Result<Vec<Bytes>> {
    if payload.len() > MAX_UDP_PAYLOAD_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "UDP payload exceeds 4096 bytes",
        ));
    }
    let header_sz = UdpDatagramFrame::header_size(addr.len());
    if header_sz >= max_datagram_size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "QUIC max datagram size too small for Hysteria 2 header",
        ));
    }
    let max_chunk = max_datagram_size - header_sz;
    if payload.len() <= max_chunk {
        let single = UdpDatagramFrame {
            session_id,
            packet_id,
            frag_id: 0,
            frag_count: 1,
            addr: addr.to_owned(),
            data: Bytes::copy_from_slice(payload),
        };
        return Ok(vec![single.encode()?]);
    }

    let chunks: Vec<&[u8]> = payload.chunks(max_chunk).collect();
    let frag_count = u8::try_from(chunks.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "UDP payload requires more than 255 fragments",
        )
    })?;
    let mut out = Vec::with_capacity(chunks.len());
    for (idx, chunk) in chunks.into_iter().enumerate() {
        let frame = UdpDatagramFrame {
            session_id,
            packet_id,
            frag_id: u8::try_from(idx).unwrap_or(u8::MAX),
            frag_count,
            addr: addr.to_owned(),
            data: Bytes::copy_from_slice(chunk),
        };
        out.push(frame.encode()?);
    }
    Ok(out)
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct DefragKey {
    session_id: u32,
    packet_id: u16,
}

struct DefragEntry {
    addr: String,
    frag_count: u8,
    received: u8,
    total_len: usize,
    frags: Vec<Option<Bytes>>,
    created: Instant,
}

#[derive(Default)]
pub struct UdpDefragmenter {
    entries: HashMap<DefragKey, DefragEntry>,
    last_gc: Option<Instant>,
}

impl UdpDefragmenter {
    fn gc(&mut self, now: Instant) {
        if let Some(last) = self.last_gc
            && now.saturating_duration_since(last) < Duration::from_secs(2)
        {
            return;
        }
        self.last_gc = Some(now);
        self.entries
            .retain(|_, entry| now.saturating_duration_since(entry.created) <= UDP_DEFRAG_TTL);
    }

    /// Feeds one parsed [`UdpDatagramFrame`] and returns `(addr, assembled_payload)` when complete.
    pub fn feed(&mut self, frame: UdpDatagramFrame) -> Option<(String, Bytes)> {
        if frame.frag_count <= 1 {
            return Some((frame.addr, frame.data));
        }
        if frame.frag_id >= frame.frag_count {
            return None;
        }
        let now = Instant::now();
        self.gc(now);
        let key = DefragKey {
            session_id: frame.session_id,
            packet_id: frame.packet_id,
        };
        let frag_idx = usize::from(frame.frag_id);
        if let Some(entry) = self.entries.get_mut(&key) {
            if entry.frag_count != frame.frag_count {
                return None;
            }
            let slot = entry.frags.get_mut(frag_idx)?;
            if slot.is_some() {
                return None;
            }
            if entry.total_len.saturating_add(frame.data.len()) > MAX_UDP_PAYLOAD_SIZE {
                return None;
            }
            entry.total_len += frame.data.len();
            *slot = Some(frame.data);
            entry.received += 1;
            if entry.received < entry.frag_count {
                return None;
            }
            let done = self.entries.remove(&key)?;
            let mut merged = BytesMut::with_capacity(done.total_len);
            for bytes in done.frags.into_iter().flatten() {
                merged.extend_from_slice(&bytes);
            }
            return Some((done.addr, merged.freeze()));
        }

        if self.entries.len() >= MAX_DEFRAG_ENTRIES || frame.data.len() > MAX_UDP_PAYLOAD_SIZE {
            return None;
        }
        let mut frags = vec![None; usize::from(frame.frag_count)];
        let data_len = frame.data.len();
        let slot = frags.get_mut(frag_idx)?;
        *slot = Some(frame.data);
        self.entries.insert(
            key,
            DefragEntry {
                addr: frame.addr,
                frag_count: frame.frag_count,
                received: 1,
                total_len: data_len,
                frags,
                created: now,
            },
        );
        None
    }
}

#[must_use]
pub fn format_host_port(host: Host, port: u16) -> String {
    match host {
        Host::Ip(IpAddr::V6(v6)) => format!("[{v6}]:{port}"),
        Host::Ip(IpAddr::V4(v4)) => format!("{v4}:{port}"),
        Host::Domain(domain) => format!("{}:{port}", domain.as_str()),
    }
}

#[must_use]
pub fn format_destination(dest: &Destination) -> String {
    format_host_port(dest.host().clone(), dest.port())
}

/// Parses a `host:port` string into a [`Host`] and non-zero port.
///
/// # Errors
/// Returns [`io::ErrorKind::InvalidData`] if the address format, host, or port is invalid.
pub fn parse_host_port(raw: &str) -> io::Result<(Host, u16)> {
    if let Ok(addr) = raw.parse::<SocketAddr>() {
        if addr.port() == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "port cannot be zero"));
        }
        return Ok((Host::Ip(addr.ip()), addr.port()));
    }
    let (host_part, port_part) = raw
        .rsplit_once(':')
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "address missing port"))?;
    let port = port_part
        .parse::<u16>()
        .ok()
        .filter(|&p| p != 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid port"))?;
    let host_unwrapped = host_part
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_part);
    if let Ok(v4) = host_unwrapped.parse::<Ipv4Addr>() {
        return Ok((Host::Ip(IpAddr::V4(v4)), port));
    }
    if let Ok(v6) = host_unwrapped.parse::<Ipv6Addr>() {
        return Ok((Host::Ip(IpAddr::V6(v6)), port));
    }
    let dom = DomainName::from_service_name(host_part)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid domain host"))?;
    Ok((Host::Domain(dom), port))
}

/// Parses a `host:port` string into a [`Destination`] for `network`.
///
/// # Errors
/// Returns [`io::ErrorKind::InvalidData`] if the address format, host, or port is invalid.
pub fn parse_destination(raw: &str, network: Network) -> io::Result<Destination> {
    let (host, port) = parse_host_port(raw)?;
    Ok(Destination::new(network, host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tcp_response_eof_cannot_invent_a_rejection_or_complete_a_partial_reply() {
        for status in [0, 1] {
            let wire = [status, 2, b'o', b'k', 2, 0, 0];
            for split in 0..wire.len() {
                let mut partial = &wire[..split];
                let error = read_tcp_response(&mut partial).await.expect_err("truncated reply");
                assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "split {split}");
            }
            let mut complete = wire.as_slice();
            let (ok, message) = read_tcp_response(&mut complete).await.expect("complete reply");
            assert_eq!(ok, status == 0);
            assert_eq!(message, "ok");
            assert!(complete.is_empty(), "padding must be consumed");
        }
    }

    #[tokio::test]
    async fn tcp_request_and_response_roundtrip() {
        let encoded = encode_tcp_request("example.com:443").unwrap();
        let mut cursor = io::Cursor::new(encoded.to_vec());
        let ty = read_varint(&mut cursor).await.unwrap();
        assert_eq!(ty, FRAME_TYPE_TCP_REQUEST);
        let addr = read_tcp_request_after_type(&mut cursor).await.unwrap();
        assert_eq!(addr, "example.com:443");

        let mut resp_wire = Vec::new();
        write_tcp_response(&mut resp_wire, false, "connection refused")
            .await
            .unwrap();
        let mut rcursor = io::Cursor::new(resp_wire);
        let (ok, msg) = read_tcp_response(&mut rcursor).await.unwrap();
        assert!(!ok);
        assert_eq!(msg, "connection refused");
    }

    #[test]
    fn udp_fragmentation_and_reassembly_roundtrip() {
        let payload = vec![0xab; 2500];
        let frames = encode_fragmented_udp(7, 42, "[::1]:5353", &payload, 1200).unwrap();
        assert!(frames.len() >= 3);
        let mut defrag = UdpDefragmenter::default();
        let mut assembled = None;
        for raw in frames.iter().rev() {
            let parsed = UdpDatagramFrame::decode(raw).unwrap();
            if let Some(res) = defrag.feed(parsed) {
                assembled = Some(res);
            }
        }
        let (addr, data) = assembled.expect("reassembled");
        assert_eq!(addr, "[::1]:5353");
        assert_eq!(data.as_ref(), payload.as_slice());
    }
}

#[cfg(test)]
mod hy2_wire_domain_target_tests {
    use super::*;

    #[tokio::test]
    async fn wire_service_name_reaches_native_tcp_route_without_relaxing_hostnames() {
        use weneed_routing_core::{
            Condition, DomainPattern, NativeRouteAction, NativeRouteRule, ResolveError,
            ResolveQuery, Resolver, RouteOptions, RouteRuleExt, Router, RoutingStrategy,
        };
        struct NoDns;
        impl Resolver for NoDns {
            fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
                Err(ResolveError::Cancelled)
            }
        }

        let target = "Edge_Node.example.";
        assert!(DomainName::from_hostname(target).is_err(), "strict config hostname");
        let data = encode_tcp_request(&format!("{target}:443")).expect("TCP request");
        let mut request = io::Cursor::new(data);
        assert_eq!(read_varint(&mut request).await.expect("request type"), FRAME_TYPE_TCP_REQUEST);
        let address = read_tcp_request_after_type(&mut request).await.expect("wire host");
        let destination = parse_destination(&address, Network::Tcp).expect("wire destination");
        let rule = NativeRouteRule {
            when: Some(Condition::Domain(Box::new([
                DomainPattern::full("edge_node.example").expect("domain pattern"),
            ]))),
            action: NativeRouteAction::Outbound { tag: "service".to_owned(), options: RouteOptions::default() },
            audit_tag: None,
            ext: RouteRuleExt::default(),
        };
        let router = Router::new(RoutingStrategy::AsIs, Vec::new(), NoDns)
            .with_native_rules(vec![rule])
            .with_final_outbound("fallback");
        let selected = router.pick_route(&destination).expect("native routing").expect("decision");
        assert_eq!(selected.outbound_tag(), "service");
        assert_eq!(selected.target().port(), 443);
        assert_eq!(selected.target().network(), Network::Tcp);
    }

    #[test]
    fn service_name_exception_does_not_relax_tls_server_names() {
        let make_plan = |name: &str| {
            let config = serde_json::json!({
                "general": {"schema":{"major":1,"minor":0}},
                "inbound":[{"tag":"in","protocol":"socks","listen":{"address":"127.0.0.1","port":1080},"settings":{}}],
                "outbound":[{"tag":"hy","protocol":"hysteria2",
                    "server":{"address":"127.0.0.1","port":443},
                    "security":{"type":"tls","settings":{"serverName":name,"trust":{"systemRoots":true}}},
                    "settings":{"password":"test"}}],
                "route":{"final":"hy"}
            });
            weneed_config_adapter::parse_native_config_json(&config.to_string())
        };
        make_plan("hy.example").expect("valid SNI control");
        let Err(err) = make_plan("hy_node.example") else {
            panic!("underscore SNI must remain invalid");
        };
        assert!(err.path().contains("serverName"), "{err}");
    }

    #[test]
    fn underscore_domain_target_roundtrips_format_and_parse() {
        for name in ["edge_node_1.example.test", "_dns.resolver.arpa"] {
            let expected_domain =
                DomainName::new(name).expect("DomainName permits underscore labels");
            let original = Destination::new(Network::Udp, Host::Domain(expected_domain), 5353);
            let text = format_destination(&original);
            {
                let (parsed_host, parsed_port) =
                    parse_host_port(&text).expect("formatted Hysteria 2 target address must parse");
                assert_eq!(parsed_port, 5353);
                assert_eq!(parsed_host, original.host().clone());
            }
            {
                let roundtrip = parse_destination(&text, Network::Tcp)
                    .expect("parse_destination must accept formatted destination");
                assert_eq!(roundtrip.network(), Network::Tcp);
                assert_eq!(roundtrip.host(), original.host());
                assert_eq!(roundtrip.port(), 5353);
            }
        }
    }

    #[test]
    fn standard_host_ports_and_malformed_inputs_keep_baseline_results() {
        for invalid in ["bad/host:80", "_bad/host:80", "bad..name:80", "[broken:80"] {
            assert!(parse_host_port(invalid).is_err(), "{invalid}");
        }
        {
            let (parsed_host, parsed_port) =
                parse_host_port("127.0.0.1:443").expect("ipv4 host port must parse");
            assert_eq!(parsed_host, Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
            assert_eq!(parsed_port, 443);
        }
        {
            let (parsed_host, parsed_port) =
                parse_host_port("[::1]:8443").expect("ipv6 host port must parse");
            assert_eq!(parsed_host, Host::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
            assert_eq!(parsed_port, 8443);
        }
        {
            let (parsed_host, parsed_port) =
                parse_host_port("example.com:53").expect("domain host port must parse");
            assert_eq!(parsed_port, 53);
            assert!(matches!(parsed_host, Host::Domain(_)));
        }
        assert!(
            parse_host_port("example.com:0").is_err(),
            "zero port must remain rejected"
        );
        assert!(
            parse_host_port("example.com:70000").is_err(),
            "overflow port must remain rejected"
        );
        assert!(
            parse_host_port("example.com").is_err(),
            "missing port must remain rejected"
        );
        assert!(
            parse_host_port("unbracketed:colon:443").is_err(),
            "unbracketed colon in host must remain rejected"
        );
    }
}

#[cfg(test)]
mod hy2_tcp_utf8_limit_tests {
    use super::*;

    #[tokio::test]
    async fn long_multibyte_response_message_clamps_to_max_wire_length() {
        let prefix = "a".repeat(MAX_MESSAGE_LENGTH - 1);
        let long_message = format!("{prefix}\u{e9}");
        let mut encoded_response = Vec::new();
        write_tcp_response(&mut encoded_response, false, &long_message)
            .await
            .expect("write TCP response to in-memory buffer");
        let mut reader = io::Cursor::new(encoded_response.clone());
        let (is_ok, decoded_message) = read_tcp_response(&mut reader)
            .await
            .expect("read_tcp_response decodes the written frame");
        assert!(
            !is_ok,
            "written TCP response must be accepted by read_tcp_response with status preserved"
        );
        assert_eq!(
            decoded_message.as_bytes(),
            prefix.as_bytes(),
            "written TCP response must be accepted by read_tcp_response as exact UTF-8 prefix"
        );
        let (wire_len, _) =
            parse_varint(&encoded_response[1..]).expect("parse response msg_len varint");
        let expected_wire_len = u64::try_from(prefix.len()).expect("prefix length fits u64");
        assert_eq!(
            wire_len, expected_wire_len,
            "wire message length must match UTF-8-boundary-clamped prefix bytes"
        );
    }

    #[tokio::test]
    async fn normal_and_exact_limit_response_messages_roundtrip() {
        let max_ascii_message = "b".repeat(MAX_MESSAGE_LENGTH);
        let cases = [
            (true, ""),
            (true, "ok"),
            (false, "connection refused"),
            (true, max_ascii_message.as_str()),
        ];
        for (expected_ok, message) in cases {
            let mut buffer = Vec::new();
            write_tcp_response(&mut buffer, expected_ok, message)
                .await
                .expect("write TCP response to in-memory buffer");
            let mut reader = io::Cursor::new(buffer);
            let (decoded_ok, decoded_text) = read_tcp_response(&mut reader)
                .await
                .expect("read back TCP response");
            assert_eq!(decoded_ok, expected_ok);
            assert_eq!(decoded_text, message);
        }
    }
}
