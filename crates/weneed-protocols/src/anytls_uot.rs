// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Shared `sing-uot` (v1 & v2) wire framing helpers for `AnyTLS` client and server.
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use weneed_routing_core::{Destination, DomainName, Host, Network};

#[cfg(feature = "transport-anytls")]
use crate::anytls_stream::{AnyTlsStreamReader, AnyTlsStreamWriter};
#[cfg(feature = "transport-anytls")]
use crate::native_socks_transport::{NativeSocksRead, NativeSocksWrite};

#[cfg(test)]
#[path = "unit_tests/uot_reader_end.rs"]
mod reader_end;

pub struct TokioUotIo<T>(pub T);

/// Encodes a SOCKS5 target address (`[atyp: 0x01|0x03|0x04][addr][port: u16be]`).
///
/// # Errors
/// Returns an error if a domain destination is empty or exceeds 255 bytes.
pub fn encode_socks5_addr(out: &mut Vec<u8>, dest: &Destination) -> io::Result<()> {
    match dest.host() {
        Host::Ip(ip) => match ip.to_canonical() {
            IpAddr::V4(v4) => {
                out.push(0x01);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.push(0x04);
                out.extend_from_slice(&v6.octets());
            }
        },
        Host::Domain(domain) => {
            let bytes = domain.as_str().as_bytes();
            let len = u8::try_from(bytes.len()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "SOCKS5 domain length exceeds 255")
            })?;
            if len == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "empty SOCKS5 domain",
                ));
            }
            out.push(0x03);
            out.push(len);
            out.extend_from_slice(bytes);
        }
    }
    out.extend_from_slice(&dest.port().to_be_bytes());
    Ok(())
}

/// Decodes a SOCKS5 target address (`[atyp: 0x01|0x03|0x04][addr][port: u16be]`).
///
/// # Errors
/// Returns an error on I/O failure or malformed SOCKS5 address framing.
pub async fn decode_socks5_addr_async<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<Destination> {
    let atyp = reader.read_u8().await?;
    let host = match atyp {
        0x01 => {
            let mut octets = [0u8; 4];
            reader.read_exact(&mut octets).await?;
            Host::Ip(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        0x03 => {
            let len = usize::from(reader.read_u8().await?);
            if len == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "empty UoT v2 SOCKS5 domain",
                ));
            }
            let mut raw = vec![0u8; len];
            reader.read_exact(&mut raw).await?;
            let text = String::from_utf8(raw)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UoT v2 domain UTF-8"))?;
            let domain = DomainName::new(text)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UoT v2 domain"))?;
            Host::Domain(domain)
        }
        0x04 => {
            let mut octets = [0u8; 16];
            reader.read_exact(&mut octets).await?;
            Host::Ip(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid UoT v2 SOCKS5 address type",
            ));
        }
    };
    let port = reader.read_u16().await?;
    Ok(Destination::new(Network::Udp, host, port))
}

/// Encodes a `sing-uot` `AddrParser` destination (`[atyp: 0x00|0x01|0x02][addr][port: u16be]`).
///
/// # Errors
/// Returns an error if a domain destination is empty or exceeds 255 bytes.
pub fn encode_addr_parser_dest(out: &mut Vec<u8>, dest: &Destination) -> io::Result<()> {
    match dest.host() {
        Host::Ip(ip) => match ip.to_canonical() {
            IpAddr::V4(v4) => {
                out.push(0x00);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.push(0x01);
                out.extend_from_slice(&v6.octets());
            }
        },
        Host::Domain(domain) => {
            let bytes = domain.as_str().as_bytes();
            let len = u8::try_from(bytes.len()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "AddrParser domain length exceeds 255",
                )
            })?;
            if len == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "empty AddrParser domain",
                ));
            }
            out.push(0x02);
            out.push(len);
            out.extend_from_slice(bytes);
        }
    }
    out.extend_from_slice(&dest.port().to_be_bytes());
    Ok(())
}

/// Cancellation-safe reader for `sing-uot` v2 Connect mode (`[len: u16be][payload]`).
pub struct UotLengthReader<R> {
    io: R,
    prefix: [u8; 2],
    prefix_len: usize,
    frame: Vec<u8>,
    offset: usize,
    target_len: Option<usize>,
}

impl<R> UotLengthReader<R> {
    pub fn new(io: R) -> Self {
        Self {
            io,
            prefix: [0u8; 2],
            prefix_len: 0,
            frame: Vec::new(),
            offset: 0,
            target_len: None,
        }
    }

    /// Reads the next length-prefixed `UoT` payload.
    ///
    /// # Errors
    /// Returns an error on unexpected EOF, underlying I/O failure, or allocation failure.
    pub async fn recv(&mut self) -> io::Result<Vec<u8>>
    where
        R: UotAsyncRead + Unpin,
    {
        self.recv_or_end().await?.ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
    }

    pub(crate) async fn recv_or_end(&mut self) -> io::Result<Option<Vec<u8>>>
    where
        R: UotAsyncRead + Unpin,
    {
        let target_len = loop {
            if let Some(target_len) = self.target_len {
                break target_len;
            }
            let Some(dst) = self.prefix.get_mut(self.prefix_len..) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid UoT prefix offset",
                ));
            };
            let n = self.io.uot_read(dst).await?;
            if n == 0 {
                if self.prefix_len == 0 {
                    return Ok(None);
                }
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            self.prefix_len = self.prefix_len.saturating_add(n);
            if self.prefix_len >= 2 {
                let len = usize::from(u16::from_be_bytes(self.prefix));
                self.prefix_len = 0;
                self.frame
                    .try_reserve_exact(len)
                    .map_err(|_| io::Error::new(io::ErrorKind::OutOfMemory, "UoT frame OOM"))?;
                self.frame.resize(len, 0);
                self.offset = 0;
                self.target_len = Some(len);
            }
        };
        while self.offset < target_len {
            let Some(dst) = self.frame.get_mut(self.offset..) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid UoT frame offset",
                ));
            };
            let n = self.io.uot_read(dst).await?;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            self.offset = self.offset.saturating_add(n);
        }
        self.target_len = None;
        Ok(Some(std::mem::take(&mut self.frame)))
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum MultiReadPhase {
    Atyp,
    FixedBody { is_v6: bool },
    DomainLen,
    DomainBodyAndLen { domain_len: usize },
    Payload { target_len: usize },
}

/// Cancellation-safe reader for `sing-uot` v1 and v2 non-connect mode
/// (`[AddrParser dest][len: u16be][payload]`).
pub struct UotMultiReader<R> {
    io: R,
    phase: MultiReadPhase,
    buf: Vec<u8>,
    offset: usize,
    parsed_dest: Option<Destination>,
}

impl<R> UotMultiReader<R> {
    pub fn new(io: R) -> Self {
        Self {
            io,
            phase: MultiReadPhase::Atyp,
            buf: Vec::new(),
            offset: 0,
            parsed_dest: None,
        }
    }

    /// Reads the next addressed `UoT` datagram.
    ///
    /// # Errors
    /// Returns an error on unexpected EOF, invalid `AddrParser` header, or I/O failure.
    pub async fn recv(&mut self) -> io::Result<(Destination, Vec<u8>)>
    where
        R: UotAsyncRead + Unpin,
    {
        self.recv_or_end().await?.ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
    }

    pub(crate) async fn recv_or_end(&mut self) -> io::Result<Option<(Destination, Vec<u8>)>>
    where
        R: UotAsyncRead + Unpin,
    {
        loop {
            match self.phase {
                MultiReadPhase::Atyp => {
                    let mut atyp = [0u8; 1];
                    let n = self.io.uot_read(&mut atyp).await?;
                    if n == 0 {
                        return Ok(None);
                    }
                    match atyp[0] {
                        0x00 => {
                            // IPv4(4) + Port(2) + Len(2) = 8 bytes
                            self.prepare_buf(8)?;
                            self.phase = MultiReadPhase::FixedBody { is_v6: false };
                        }
                        0x01 => {
                            // IPv6(16) + Port(2) + Len(2) = 20 bytes
                            self.prepare_buf(20)?;
                            self.phase = MultiReadPhase::FixedBody { is_v6: true };
                        }
                        0x02 => {
                            self.phase = MultiReadPhase::DomainLen;
                        }
                        _ => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "invalid UoT AddrParser ATYP",
                            ));
                        }
                    }
                }
                MultiReadPhase::FixedBody { is_v6 } => {
                    self.fill_buf().await?;
                    let (dest, payload_len) = self.parse_fixed_header(is_v6)?;
                    self.parsed_dest = Some(dest);
                    self.prepare_buf(payload_len)?;
                    self.phase = MultiReadPhase::Payload {
                        target_len: payload_len,
                    };
                }
                MultiReadPhase::DomainLen => {
                    let mut len_b = [0u8; 1];
                    let n = self.io.uot_read(&mut len_b).await?;
                    if n == 0 {
                        return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                    }
                    let domain_len = usize::from(len_b[0]);
                    if domain_len == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "empty UoT AddrParser domain",
                        ));
                    }
                    // domain_len + Port(2) + Len(2)
                    self.prepare_buf(domain_len + 4)?;
                    self.phase = MultiReadPhase::DomainBodyAndLen { domain_len };
                }
                MultiReadPhase::DomainBodyAndLen { domain_len } => {
                    self.fill_buf().await?;
                    let (dest, payload_len) = self.parse_domain_header(domain_len)?;
                    self.parsed_dest = Some(dest);
                    self.prepare_buf(payload_len)?;
                    self.phase = MultiReadPhase::Payload {
                        target_len: payload_len,
                    };
                }
                MultiReadPhase::Payload { target_len } => {
                    let _ = target_len;
                    self.fill_buf().await?;
                    let dest = self
                        .parsed_dest
                        .take()
                        .ok_or_else(|| io::Error::other("missing parsed UoT destination"))?;
                    let payload = std::mem::take(&mut self.buf);
                    self.offset = 0;
                    self.phase = MultiReadPhase::Atyp;
                    return Ok(Some((dest, payload)));
                }
            }
        }
    }

    fn parse_fixed_header(&self, is_v6: bool) -> io::Result<(Destination, usize)> {
        let (ip, tail) = if is_v6 {
            let Some((&octets, rest)) = self.buf.split_first_chunk::<16>() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated UoT IPv6 header",
                ));
            };
            (IpAddr::V6(Ipv6Addr::from(octets)).to_canonical(), rest)
        } else {
            let Some((&octets, rest)) = self.buf.split_first_chunk::<4>() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated UoT IPv4 header",
                ));
            };
            (IpAddr::V4(Ipv4Addr::from(octets)), rest)
        };
        let Some((&[p0, p1, l0, l1], _)) = tail.split_first_chunk::<4>() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated UoT port/length header",
            ));
        };
        let port = u16::from_be_bytes([p0, p1]);
        let payload_len = usize::from(u16::from_be_bytes([l0, l1]));
        Ok((Destination::new(Network::Udp, Host::Ip(ip), port), payload_len))
    }

    fn parse_domain_header(&self, domain_len: usize) -> io::Result<(Destination, usize)> {
        let Some((raw_domain_bytes, rest)) = self.buf.split_at_checked(domain_len) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated UoT domain header",
            ));
        };
        let raw_domain = std::str::from_utf8(raw_domain_bytes).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid UoT domain UTF-8")
        })?;
        let domain = DomainName::new(raw_domain.to_owned())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UoT domain"))?;
        let Some((&[p0, p1, l0, l1], _)) = rest.split_first_chunk::<4>() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated UoT domain port/length header",
            ));
        };
        let port = u16::from_be_bytes([p0, p1]);
        let payload_len = usize::from(u16::from_be_bytes([l0, l1]));
        Ok((
            Destination::new(Network::Udp, Host::Domain(domain), port),
            payload_len,
        ))
    }

    fn prepare_buf(&mut self, len: usize) -> io::Result<()> {
        self.buf.clear();
        self.buf
            .try_reserve_exact(len)
            .map_err(|_| io::Error::new(io::ErrorKind::OutOfMemory, "UoT packet buffer OOM"))?;
        self.buf.resize(len, 0);
        self.offset = 0;
        Ok(())
    }

    async fn fill_buf(&mut self) -> io::Result<()>
    where
        R: UotAsyncRead + Unpin,
    {
        while self.offset < self.buf.len() {
            let Some(dst) = self.buf.get_mut(self.offset..) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid UoT buffer offset",
                ));
            };
            let n = self.io.uot_read(dst).await?;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            self.offset = self.offset.saturating_add(n);
        }
        Ok(())
    }
}

#[allow(
    async_fn_in_trait,
    reason = "Public UoT reader trait implemented for concrete internal stream adapters"
)]
pub trait UotAsyncRead {
    async fn uot_read(&mut self, buf: &mut [u8]) -> io::Result<usize>;
}

#[cfg(feature = "transport-anytls")]
impl UotAsyncRead for AnyTlsStreamReader {
    async fn uot_read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        NativeSocksRead::read(self, buf).await
    }
}

impl<R: AsyncRead + Unpin> UotAsyncRead for TokioUotIo<R> {
    async fn uot_read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        AsyncReadExt::read(&mut self.0, buf).await
    }
}

#[allow(
    async_fn_in_trait,
    reason = "Public UoT writer trait implemented for concrete internal stream adapters"
)]
pub trait UotAsyncWrite {
    async fn uot_write_all(&mut self, buf: &[u8]) -> io::Result<()>;
    async fn uot_close(&mut self) -> io::Result<()>;
}

#[cfg(feature = "transport-anytls")]
impl UotAsyncWrite for AnyTlsStreamWriter {
    async fn uot_write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        let written = <Self as NativeSocksWrite>::write(self, buf).await?;
        if written != buf.len() {
            return Err(io::Error::from(io::ErrorKind::WriteZero));
        }
        Ok(())
    }

    async fn uot_close(&mut self) -> io::Result<()> {
        self.close_session().await
    }
}

impl<W: AsyncWrite + Unpin> UotAsyncWrite for TokioUotIo<W> {
    async fn uot_write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        AsyncWriteExt::write_all(&mut self.0, buf).await?;
        AsyncWriteExt::flush(&mut self.0).await
    }

    async fn uot_close(&mut self) -> io::Result<()> {
        AsyncWriteExt::shutdown(&mut self.0).await
    }
}

#[cfg(feature = "transport-anytls")]
pub enum AnyTlsUdpClientReader {
    V2Connect(UotLengthReader<AnyTlsStreamReader>),
    MultiFixed(UotMultiReader<AnyTlsStreamReader>),
}

#[cfg(feature = "transport-anytls")]
impl AnyTlsUdpClientReader {
    #[must_use]
    pub fn v2_connect(io: AnyTlsStreamReader) -> Self {
        Self::V2Connect(UotLengthReader::new(io))
    }

    #[must_use]
    pub fn v1(io: AnyTlsStreamReader) -> Self {
        Self::MultiFixed(UotMultiReader::new(io))
    }

    /// Receives one UDP payload from the `UoT` stream.
    ///
    /// # Errors
    /// Returns an error on EOF, framing error, or underlying stream I/O failure.
    pub async fn recv(&mut self) -> io::Result<Vec<u8>> {
        match self {
            Self::V2Connect(r) => r.recv().await,
            Self::MultiFixed(r) => r.recv().await.map(|(_, payload)| payload),
        }
    }
}

#[cfg(feature = "transport-anytls")]
pub enum AnyTlsUdpClientWriter {
    V2Connect {
        io: AnyTlsStreamWriter,
    },
    MultiFixed {
        io: AnyTlsStreamWriter,
        fixed_addr: Vec<u8>,
    },
}

#[cfg(feature = "transport-anytls")]
impl AnyTlsUdpClientWriter {
    #[must_use]
    pub fn v2_connect(io: AnyTlsStreamWriter) -> Self {
        Self::V2Connect { io }
    }

    #[must_use]
    pub fn v1(io: AnyTlsStreamWriter, fixed_addr: Vec<u8>) -> Self {
        Self::MultiFixed { io, fixed_addr }
    }

    /// Sends one UDP payload over the `UoT` stream.
    ///
    /// # Errors
    /// Returns an error if the payload exceeds 64 KiB or stream write fails.
    pub async fn send(&mut self, payload: &[u8]) -> io::Result<()> {
        let len = u16::try_from(payload.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "UDP payload exceeds 64KiB"))?;
        match self {
            Self::V2Connect { io } => {
                let mut framed = Vec::with_capacity(2 + payload.len());
                framed.extend_from_slice(&len.to_be_bytes());
                framed.extend_from_slice(payload);
                io.uot_write_all(&framed).await
            }
            Self::MultiFixed { io, fixed_addr } => {
                let mut framed = Vec::with_capacity(fixed_addr.len() + 2 + payload.len());
                framed.extend_from_slice(fixed_addr);
                framed.extend_from_slice(&len.to_be_bytes());
                framed.extend_from_slice(payload);
                io.uot_write_all(&framed).await
            }
        }
    }

    /// Closes the underlying `UoT` stream.
    ///
    /// # Errors
    /// Returns an error if stream shutdown fails.
    pub async fn close(&mut self) -> io::Result<()> {
        match self {
            Self::V2Connect { io } | Self::MultiFixed { io, .. } => io.uot_close().await,
        }
    }
}

/// Multi-target (`sing-uot` v2 `isConnect = 0`) client reader returning each packet's source
/// [`Destination`] decoded from the per-packet `AddrParser` header.
#[cfg(feature = "transport-anytls")]
pub struct AnyTlsUdpMultiReader {
    inner: UotMultiReader<AnyTlsStreamReader>,
}

#[cfg(feature = "transport-anytls")]
impl AnyTlsUdpMultiReader {
    #[must_use]
    pub fn new(io: AnyTlsStreamReader) -> Self {
        Self {
            inner: UotMultiReader::new(io),
        }
    }

    /// Receives one addressed UDP payload from the multi-target `UoT` stream.
    ///
    /// # Errors
    /// Returns an error on EOF, malformed header, or stream I/O failure.
    pub async fn recv_with_addr(&mut self) -> io::Result<(Destination, Vec<u8>)> {
        self.inner.recv().await
    }
}

/// Multi-target (`sing-uot` v2 `isConnect = 0`) client writer framing every datagram with its
/// per-packet `AddrParser` destination header + `u16be` length + payload.
#[cfg(feature = "transport-anytls")]
pub struct AnyTlsUdpMultiWriter {
    io: AnyTlsStreamWriter,
}

#[cfg(feature = "transport-anytls")]
impl AnyTlsUdpMultiWriter {
    #[must_use]
    pub fn new(io: AnyTlsStreamWriter) -> Self {
        Self { io }
    }

    /// Sends one UDP payload addressed to `target` over the multi-target `UoT` stream.
    ///
    /// # Errors
    /// Returns an error if the payload exceeds 64 KiB, address encoding fails, or stream write fails.
    pub async fn send_to(&mut self, target: &Destination, payload: &[u8]) -> io::Result<()> {
        let len = u16::try_from(payload.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "UDP payload exceeds 64KiB"))?;
        let mut framed = Vec::with_capacity(64 + payload.len());
        encode_addr_parser_dest(&mut framed, target)?;
        framed.extend_from_slice(&len.to_be_bytes());
        framed.extend_from_slice(payload);
        self.io.uot_write_all(&framed).await
    }

    /// Closes the underlying multi-target `UoT` stream.
    ///
    /// # Errors
    /// Returns an error if stream shutdown fails.
    pub async fn close(&mut self) -> io::Result<()> {
        self.io.uot_close().await
    }
}
