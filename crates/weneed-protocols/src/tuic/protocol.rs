// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! TUIC v5 (`VER = 0x05`) wire protocol codec, RFC 5705 EKM derivation, and bounded UDP fragmentation.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt};
use weneed_routing_core::{Destination, DomainName, Host, Network};

/// TUIC v5 protocol version byte.
pub const TUIC_VERSION: u8 = 0x05;

/// TUIC v5 command codes (`SPEC.md`).
pub const CMD_AUTHENTICATE: u8 = 0x00;
pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_PACKET: u8 = 0x02;
pub const CMD_DISSOCIATE: u8 = 0x03;
pub const CMD_HEARTBEAT: u8 = 0x04;

/// TUIC v5 address types (`SPEC.md`).
pub const ADDR_NONE: u8 = 0xff;
pub const ADDR_DOMAIN: u8 = 0x00;
pub const ADDR_IPV4: u8 = 0x01;
pub const ADDR_IPV6: u8 = 0x02;

/// Default maximum QUIC datagram frame payload size when peer reports smaller/unknown.
pub const DEFAULT_MAX_DATAGRAM_FRAME_SIZE: usize = 1200;
/// Maximum reassembled UDP payload size allowed by TUIC v5 (`u16::MAX`).
pub const MAX_UDP_PAYLOAD: usize = 65_535;
/// Fixed header size before `ADDR` in `Packet(0x02)`:
/// `VER(1) + TYPE(1) + ASSOC_ID(2) + PKT_ID(2) + FRAG_TOTAL(1) + FRAG_ID(1) + SIZE(2)`.
pub const PACKET_FIXED_HEADER_LEN: usize = 10;

/// QUIC application close code for orderly connection shutdown.
pub const CLOSE_ERR_CODE_OK: u32 = 0x00;
/// QUIC application close code for TUIC protocol violation / auth failure.
pub const CLOSE_ERR_CODE_PROTOCOL: u32 = 0x01;

/// Bounded UDP fragment reassembly constants (modeled after `Shoes 0.3.8`).
const MAX_PENDING_FRAGMENT_PACKETS: usize = 64;
const MAX_BUFFERED_FRAGMENT_BYTES: usize = 1024 * 1024;
const FRAGMENT_TTL: Duration = Duration::from_secs(5);

/// Canonical TUIC v5 wire address.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TuicAddress {
    None,
    Domain(String, u16),
    Socket(SocketAddr),
}

impl TuicAddress {
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        match self {
            Self::None => 1,
            Self::Domain(domain, _) => 1 + 1 + domain.len() + 2,
            Self::Socket(SocketAddr::V4(_)) => 1 + 4 + 2,
            Self::Socket(SocketAddr::V6(_)) => 1 + 16 + 2,
        }
    }

    /// Encodes this address in TUIC v5 wire format into `out`.
    ///
    /// # Errors
    /// Returns an error if a domain name is empty or exceeds 255 bytes.
    pub fn encode(&self, out: &mut Vec<u8>) -> io::Result<()> {
        match self {
            Self::None => {
                out.push(ADDR_NONE);
            }
            Self::Domain(domain, port) => {
                let bytes = domain.as_bytes();
                let len = u8::try_from(bytes.len()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "TUIC domain length > 255")
                })?;
                if len == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "empty TUIC domain",
                    ));
                }
                out.push(ADDR_DOMAIN);
                out.push(len);
                out.extend_from_slice(bytes);
                out.extend_from_slice(&port.to_be_bytes());
            }
            Self::Socket(SocketAddr::V4(v4)) => {
                out.push(ADDR_IPV4);
                out.extend_from_slice(&v4.ip().octets());
                out.extend_from_slice(&v4.port().to_be_bytes());
            }
            Self::Socket(SocketAddr::V6(v6)) => {
                if let Some(mapped_v4) = v6.ip().to_ipv4_mapped() {
                    out.push(ADDR_IPV4);
                    out.extend_from_slice(&mapped_v4.octets());
                } else {
                    out.push(ADDR_IPV6);
                    out.extend_from_slice(&v6.ip().octets());
                }
                out.extend_from_slice(&v6.port().to_be_bytes());
            }
        }
        Ok(())
    }

    /// Decodes a TUIC v5 wire address from the start of `buf`, returning the address and byte length consumed.
    ///
    /// # Errors
    /// Returns an error if `buf` is truncated, has an invalid address type, or contains invalid UTF-8.
    pub fn decode_slice(buf: &[u8]) -> io::Result<(Self, usize)> {
        let Some((&atyp, rest)) = buf.split_first() else {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        };
        match atyp {
            ADDR_NONE => Ok((Self::None, 1)),
            ADDR_DOMAIN => {
                let Some((&dlen_u8, rest)) = rest.split_first() else {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                };
                let dlen = usize::from(dlen_u8);
                if dlen == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "empty TUIC domain address",
                    ));
                }
                let Some((domain_bytes, rest)) = rest.split_at_checked(dlen) else {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                };
                let Some((&port_bytes, _)) = rest.split_first_chunk::<2>() else {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                };
                let domain_str = std::str::from_utf8(domain_bytes).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 TUIC domain")
                })?;
                let port = u16::from_be_bytes(port_bytes);
                Ok((Self::Domain(domain_str.to_owned(), port), 2 + dlen + 2))
            }
            ADDR_IPV4 => {
                let Some((&[a, b, c, d, p0, p1], _)) = rest.split_first_chunk::<6>() else {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                };
                let ip = IpAddr::V4(Ipv4Addr::new(a, b, c, d));
                let port = u16::from_be_bytes([p0, p1]);
                Ok((Self::Socket(SocketAddr::new(ip, port)), 7))
            }
            ADDR_IPV6 => {
                let Some((&octets, rest)) = rest.split_first_chunk::<16>() else {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                };
                let Some((&port_bytes, _)) = rest.split_first_chunk::<2>() else {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                };
                // Normalize IPv4-mapped IPv6 to canonical IPv4 per routing invariant.
                let ip = IpAddr::V6(Ipv6Addr::from(octets)).to_canonical();
                let port = u16::from_be_bytes(port_bytes);
                Ok((Self::Socket(SocketAddr::new(ip, port)), 19))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported TUIC address type",
            )),
        }
    }

    /// Reads and decodes a TUIC v5 wire address from `reader`.
    ///
    /// # Errors
    /// Returns an error if reading fails, the address type is unsupported, or a domain is invalid.
    pub async fn decode_async<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Self> {
        let atyp = reader.read_u8().await?;
        match atyp {
            ADDR_NONE => Ok(Self::None),
            ADDR_DOMAIN => {
                let dlen = usize::from(reader.read_u8().await?);
                if dlen == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "empty TUIC domain address",
                    ));
                }
                let mut raw = vec![0u8; dlen + 2];
                reader.read_exact(&mut raw).await?;
                let (domain_bytes, port_tail) = raw
                    .split_at_checked(dlen)
                    .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
                let (&port_bytes, _) = port_tail
                    .split_first_chunk::<2>()
                    .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
                let port = u16::from_be_bytes(port_bytes);
                let domain_str = std::str::from_utf8(domain_bytes).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 TUIC domain")
                })?;
                Ok(Self::Domain(domain_str.to_owned(), port))
            }
            ADDR_IPV4 => {
                let mut raw = [0u8; 6];
                reader.read_exact(&mut raw).await?;
                let ip = IpAddr::V4(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]));
                let port = u16::from_be_bytes([raw[4], raw[5]]);
                Ok(Self::Socket(SocketAddr::new(ip, port)))
            }
            ADDR_IPV6 => {
                let mut raw = [0u8; 18];
                reader.read_exact(&mut raw).await?;
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&raw[..16]);
                let ip = IpAddr::V6(Ipv6Addr::from(octets)).to_canonical();
                let port = u16::from_be_bytes([raw[16], raw[17]]);
                Ok(Self::Socket(SocketAddr::new(ip, port)))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported TUIC address type",
            )),
        }
    }

    /// Converts a routing [`Destination`] into a TUIC wire address.
    ///
    /// # Errors
    /// Never fails for valid `Destination` values; returns `io::Result` for codec symmetry.
    pub fn from_destination(dest: &Destination) -> io::Result<Self> {
        match dest.host() {
            Host::Ip(ip) => Ok(Self::Socket(SocketAddr::new(ip.to_canonical(), dest.port()))),
            Host::Domain(domain) => Ok(Self::Domain(domain.as_str().to_owned(), dest.port())),
        }
    }

    #[must_use]
    pub fn to_destination(&self, network: Network) -> Option<Destination> {
        match self {
            Self::Socket(sa) if sa.port() != 0 => {
                Some(Destination::new(network, Host::Ip(sa.ip().to_canonical()), sa.port()))
            }
            Self::Domain(raw, port) if *port != 0 => {
                let dom = DomainName::new(raw.clone()).ok()?;
                Some(Destination::new(network, Host::Domain(dom), *port))
            }
            _ => None,
        }
    }

    /// Key uniquely distinguishing address family/host representation vs port for NAT caching (`inboundTargetType` safe).
    #[must_use]
    pub fn nat_key(&self) -> Option<(String, u16)> {
        match self {
            Self::None => None,
            Self::Socket(sa) => Some((format!("ip:{}", sa.ip().to_canonical()), sa.port())),
            Self::Domain(d, p) => Some((format!("dom:{}", d.to_ascii_lowercase()), *p)),
        }
    }
}

/// Derives the 32-byte TUIC v5 authentication token using RFC 5705 `TLS_ExportKeyingMaterial`.
///
/// # Errors
/// Returns an error if the QUIC connection cannot export TLS keying material.
pub fn derive_ekm_token(
    conn: &quinn::Connection,
    uuid: &[u8; 16],
    password: &[u8],
) -> io::Result<[u8; 32]> {
    let mut token = [0u8; 32];
    conn.export_keying_material(&mut token, uuid, password)
        .map_err(|_| io::Error::other("TLS export_keying_material failed for TUIC auth"))?;
    Ok(token)
}

#[must_use]
pub fn ct_eq_32(lhs: &[u8; 32], rhs: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&a, &b) in lhs.iter().zip(rhs.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Encodes `Authenticate(0x00)` command frame (`50` bytes).
#[must_use]
pub fn encode_authenticate(uuid: &[u8; 16], token: &[u8; 32]) -> [u8; 50] {
    let mut out = [0u8; 50];
    out[0] = TUIC_VERSION;
    out[1] = CMD_AUTHENTICATE;
    out[2..18].copy_from_slice(uuid);
    out[18..50].copy_from_slice(token);
    out
}

/// Encodes `Connect(0x01)` stream header (`[0x05, 0x01, ADDR]`).
///
/// # Errors
/// Returns an error if encoding `addr` fails.
pub fn encode_connect(addr: &TuicAddress) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(2 + addr.encoded_len());
    out.push(TUIC_VERSION);
    out.push(CMD_CONNECT);
    addr.encode(&mut out)?;
    Ok(out)
}

/// Encodes `Dissociate(0x03)` stream header (`4` bytes).
#[must_use]
pub fn encode_dissociate(assoc_id: u16) -> [u8; 4] {
    let be = assoc_id.to_be_bytes();
    [TUIC_VERSION, CMD_DISSOCIATE, be[0], be[1]]
}

/// Encodes `Heartbeat(0x04)` datagram (`2` bytes).
#[must_use]
pub fn encode_heartbeat() -> [u8; 2] {
    [TUIC_VERSION, CMD_HEARTBEAT]
}

/// Encodes a single `Packet(0x02)` `UniStream` (`quic` UDP mode, no fragmentation needed up to 65535 B).
///
/// # Errors
/// Returns an error if `payload` exceeds `u16::MAX` bytes or encoding `addr` fails.
pub fn encode_packet_uni(
    assoc_id: u16,
    pkt_id: u16,
    addr: &TuicAddress,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let plen = u16::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "UDP payload > 65535"))?;
    let mut out = Vec::with_capacity(PACKET_FIXED_HEADER_LEN + addr.encoded_len() + payload.len());
    out.push(TUIC_VERSION);
    out.push(CMD_PACKET);
    out.extend_from_slice(&assoc_id.to_be_bytes());
    out.extend_from_slice(&pkt_id.to_be_bytes());
    out.push(1); // frag_total = 1
    out.push(0); // frag_id = 0
    out.extend_from_slice(&plen.to_be_bytes());
    addr.encode(&mut out)?;
    out.extend_from_slice(payload);
    Ok(out)
}

/// Encodes `Packet(0x02)` QUIC Datagram(s) (`native` UDP mode), automatically fragmenting when needed
/// while clamping per-fragment payload to `min(configured_payload_cap, conn_max_datagram - header_len)`.
///
/// # Errors
/// Returns an error if the payload exceeds 65535 bytes, the MTU cannot fit a fragment header,
/// address encoding fails, or fragmentation would require more than 255 fragments.
pub fn encode_packet_datagrams(
    assoc_id: u16,
    pkt_id: u16,
    addr: &TuicAddress,
    payload: &[u8],
    conn_max_datagram: usize,
    configured_payload_cap: Option<u16>,
) -> io::Result<Vec<Bytes>> {
    if payload.len() > MAX_UDP_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "UDP payload exceeds 65535 bytes",
        ));
    }
    let first_header_len = PACKET_FIXED_HEADER_LEN + addr.encoded_len();
    let rest_header_len = PACKET_FIXED_HEADER_LEN + 1; // AddrType::None (0xff) = 1 B
    let user_cap = configured_payload_cap.map_or(MAX_UDP_PAYLOAD, usize::from);
    let first_cap = conn_max_datagram
        .saturating_sub(first_header_len)
        .min(user_cap);
    let rest_cap = conn_max_datagram
        .saturating_sub(rest_header_len)
        .min(user_cap);
    if first_cap == 0 || rest_cap == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "QUIC datagram MTU too small for TUIC Packet header",
        ));
    }

    if payload.len() <= first_cap {
        let payload_len = u16::try_from(payload.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "UDP payload exceeds 65535 bytes")
        })?;
        let mut buf = BytesMut::with_capacity(first_header_len + payload.len());
        buf.put_u8(TUIC_VERSION);
        buf.put_u8(CMD_PACKET);
        buf.put_u16(assoc_id);
        buf.put_u16(pkt_id);
        buf.put_u8(1);
        buf.put_u8(0);
        buf.put_u16(payload_len);
        let mut addr_bytes = Vec::with_capacity(addr.encoded_len());
        addr.encode(&mut addr_bytes)?;
        buf.put_slice(&addr_bytes);
        buf.put_slice(payload);
        return Ok(vec![buf.freeze()]);
    }

    let (first_chunk, remaining) = payload.split_at_checked(first_cap).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "TUIC UDP fragment split out of bounds",
        )
    })?;
    let tail_chunks: Vec<&[u8]> = remaining.chunks(rest_cap).collect();
    let total_frags = 1usize + tail_chunks.len();
    let frag_total = u8::try_from(total_frags).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "TUIC UDP packet requires > 255 fragments",
        )
    })?;

    let mut addr_bytes = Vec::with_capacity(addr.encoded_len());
    addr.encode(&mut addr_bytes)?;

    let mut frames = Vec::with_capacity(total_frags);
    {
        let first_len = u16::try_from(first_chunk.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "UDP fragment exceeds 65535 bytes")
        })?;
        let mut buf = BytesMut::with_capacity(first_header_len + first_chunk.len());
        buf.put_u8(TUIC_VERSION);
        buf.put_u8(CMD_PACKET);
        buf.put_u16(assoc_id);
        buf.put_u16(pkt_id);
        buf.put_u8(frag_total);
        buf.put_u8(0);
        buf.put_u16(first_len);
        buf.put_slice(&addr_bytes);
        buf.put_slice(first_chunk);
        frames.push(buf.freeze());
    }
    for (idx, chunk) in tail_chunks.into_iter().enumerate() {
        let frag_id = u8::try_from(idx + 1).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUIC UDP packet fragment index exceeds 255",
            )
        })?;
        let chunk_len = u16::try_from(chunk.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "UDP fragment exceeds 65535 bytes")
        })?;
        let mut buf = BytesMut::with_capacity(rest_header_len + chunk.len());
        buf.put_u8(TUIC_VERSION);
        buf.put_u8(CMD_PACKET);
        buf.put_u16(assoc_id);
        buf.put_u16(pkt_id);
        buf.put_u8(frag_total);
        buf.put_u8(frag_id);
        buf.put_u16(chunk_len);
        buf.put_u8(ADDR_NONE);
        buf.put_slice(chunk);
        frames.push(buf.freeze());
    }
    Ok(frames)
}

/// Parsed TUIC v5 `Packet(0x02)` header.
#[derive(Clone, Debug)]
pub struct PacketHeader {
    pub assoc_id: u16,
    pub pkt_id: u16,
    pub frag_total: u8,
    pub frag_id: u8,
    pub size: u16,
    pub addr: TuicAddress,
}

/// Inbound datagram decoded from QUIC Datagram frame.
#[derive(Clone, Debug)]
pub enum InboundDatagram {
    Packet(PacketHeader, Bytes),
    Heartbeat,
}

/// Decodes one TUIC v5 QUIC datagram (`Heartbeat` or `Packet`).
///
/// # Errors
/// Returns an error if the datagram is truncated, has an invalid version/command,
/// or has a malformed address or payload length mismatch.
pub fn decode_datagram(raw: &[u8]) -> io::Result<InboundDatagram> {
    let Some((&[ver, cmd], rest)) = raw.split_first_chunk::<2>() else {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
    };
    if ver != TUIC_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected TUIC datagram version",
        ));
    }
    match cmd {
        CMD_HEARTBEAT => {
            if !rest.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "trailing bytes on TUIC Heartbeat datagram",
                ));
            }
            Ok(InboundDatagram::Heartbeat)
        }
        CMD_PACKET => {
            let Some((&[a0, a1, p0, p1, frag_total, frag_id, s0, s1], after_fixed)) =
                rest.split_first_chunk::<8>()
            else {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            };
            let assoc_id = u16::from_be_bytes([a0, a1]);
            let pkt_id = u16::from_be_bytes([p0, p1]);
            let size = u16::from_be_bytes([s0, s1]);
            let (addr, addr_len) = TuicAddress::decode_slice(after_fixed)?;
            let payload_slice = after_fixed.get(addr_len..).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TUIC Packet datagram length mismatch",
                )
            })?;
            if payload_slice.len() != usize::from(size) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TUIC Packet datagram length mismatch",
                ));
            }
            Ok(InboundDatagram::Packet(
                PacketHeader {
                    assoc_id,
                    pkt_id,
                    frag_total,
                    frag_id,
                    size,
                    addr,
                },
                Bytes::copy_from_slice(payload_slice),
            ))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid TUIC datagram command type",
        )),
    }
}

/// Reads the body of `Packet(0x02)` on a `UniStream` right after `[0x05, 0x02]`.
///
/// # Errors
/// Returns an error if reading the fixed header, address, or payload from `reader` fails.
pub async fn read_packet_uni_after_cmd<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<(PacketHeader, Bytes)> {
    let mut fixed = [0u8; 8];
    reader.read_exact(&mut fixed).await?;
    let assoc_id = u16::from_be_bytes([fixed[0], fixed[1]]);
    let pkt_id = u16::from_be_bytes([fixed[2], fixed[3]]);
    let frag_total = fixed[4];
    let frag_id = fixed[5];
    let size = u16::from_be_bytes([fixed[6], fixed[7]]);
    let addr = TuicAddress::decode_async(reader).await?;
    // Grow only as the peer supplies data. A declared length alone must not
    // reserve the entire packet, even on an authenticated stream.
    let mut payload = Vec::new();
    let read = reader.take(u64::from(size)).read_to_end(&mut payload).await?;
    if read != usize::from(size) {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok((
        PacketHeader {
            assoc_id,
            pkt_id,
            frag_total,
            frag_id,
            size,
            addr,
        },
        Bytes::from(payload),
    ))
}

struct FragmentBucket {
    created_at: Instant,
    frag_total: u8,
    received_count: usize,
    total_payload_bytes: usize,
    addr: Option<TuicAddress>,
    parts: Vec<Option<Bytes>>,
}

/// Bounded per-connection UDP fragment reassembler (`MAX_PACKETS = 64`, `MAX_BYTES = 1 MiB`, `TTL = 5s`).
#[derive(Default)]
pub struct UdpFragments {
    buckets: HashMap<(u16, u16), FragmentBucket>,
    total_bytes: usize,
}

impl UdpFragments {
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn purge_expired(&mut self, now: Instant) {
        let mut freed = 0usize;
        self.buckets.retain(|_, bucket| {
            let expired = now.saturating_duration_since(bucket.created_at) >= FRAGMENT_TTL;
            if expired {
                freed = freed.saturating_add(bucket.total_payload_bytes);
            }
            !expired
        });
        self.total_bytes = self.total_bytes.saturating_sub(freed);
    }

    fn remove_bucket(&mut self, key: (u16, u16)) {
        if let Some(removed) = self.buckets.remove(&key) {
            self.total_bytes = self.total_bytes.saturating_sub(removed.total_payload_bytes);
        }
    }

    /// Feeds one `Packet(0x02)` fragment and returns a complete `(assoc_id, addr, payload)` when assembled.
    /// Malformed or conflicting fragments invalidate only `(assoc_id, pkt_id)` without failing the connection.
    pub fn insert(
        &mut self,
        header: PacketHeader,
        payload: Bytes,
    ) -> Option<(u16, TuicAddress, Bytes)> {
        let key = (header.assoc_id, header.pkt_id);
        if usize::from(header.size) != payload.len()
            || header.frag_total == 0
            || header.frag_id >= header.frag_total
        {
            self.remove_bucket(key);
            return None;
        }
        if header.frag_total == 1 {
            self.remove_bucket(key);
            if matches!(header.addr, TuicAddress::None) {
                return None;
            }
            return Some((header.assoc_id, header.addr, payload));
        }

        let now = Instant::now();
        self.purge_expired(now);

        let frag_idx = usize::from(header.frag_id);
        let frag_total_usize = usize::from(header.frag_total);

        if let Some(bucket) = self.buckets.get(&key) {
            if bucket.frag_total != header.frag_total {
                self.remove_bucket(key);
                return None;
            }
            if frag_idx == 0 && matches!(header.addr, TuicAddress::None) {
                self.remove_bucket(key);
                return None;
            }
            if bucket.parts.get(frag_idx).is_none_or(Option::is_some) {
                self.remove_bucket(key);
                return None;
            }
            if bucket.total_payload_bytes.saturating_add(payload.len()) > MAX_UDP_PAYLOAD {
                self.remove_bucket(key);
                return None;
            }
            if self.total_bytes.saturating_add(payload.len()) > MAX_BUFFERED_FRAGMENT_BYTES {
                return None;
            }
        } else {
            if self.buckets.len() >= MAX_PENDING_FRAGMENT_PACKETS {
                return None;
            }
            if self.total_bytes.saturating_add(payload.len()) > MAX_BUFFERED_FRAGMENT_BYTES {
                return None;
            }
            if frag_idx == 0 && matches!(header.addr, TuicAddress::None) {
                return None;
            }
            self.buckets.insert(
                key,
                FragmentBucket {
                    created_at: now,
                    frag_total: header.frag_total,
                    received_count: 0,
                    total_payload_bytes: 0,
                    addr: None,
                    parts: vec![None; frag_total_usize],
                },
            );
        }

        let bucket = self.buckets.get_mut(&key)?;
        if frag_idx == 0 {
            bucket.addr = Some(header.addr);
        }
        let plen = payload.len();
        let slot = bucket.parts.get_mut(frag_idx)?;
        *slot = Some(payload);
        bucket.received_count += 1;
        bucket.total_payload_bytes += plen;
        self.total_bytes += plen;

        if bucket.received_count < frag_total_usize {
            return None;
        }

        let completed = self.buckets.remove(&key)?;
        self.total_bytes = self.total_bytes.saturating_sub(completed.total_payload_bytes);
        let addr = completed.addr?;
        let mut out = BytesMut::with_capacity(completed.total_payload_bytes);
        for part in completed.parts {
            let chunk = part?;
            out.extend_from_slice(&chunk);
        }
        Some((header.assoc_id, addr, out.freeze()))
    }
}
