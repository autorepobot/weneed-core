// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Self-contained `sing-UoT` (v1 & v2) codec and QUIC `BiStream` wrapper for TUIC.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use weneed_routing_core::{Destination, DomainName, Host, Network};

pub const UOT_V1_MAGIC_DOMAIN: &str = "sp.udp-over-tcp.arpa";
pub const UOT_V2_MAGIC_DOMAIN: &str = "sp.v2.udp-over-tcp.arpa";
pub const SING_MUX_MAGIC_DOMAIN: &str = "sp.mux.sing-box.arpa";
pub const MAX_UOT_UDP_FRAME: usize = 65_535;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UotMagicKind {
    V1,
    V2,
}

#[must_use]
pub fn classify_tuic_magic_domain(domain: &str) -> Option<UotMagicKind> {
    if domain.eq_ignore_ascii_case(UOT_V2_MAGIC_DOMAIN) {
        Some(UotMagicKind::V2)
    } else if domain.eq_ignore_ascii_case(UOT_V1_MAGIC_DOMAIN) {
        Some(UotMagicKind::V1)
    } else {
        None
    }
}

#[must_use]
pub fn is_forbidden_sing_mux_domain(domain: &str) -> bool {
    domain.trim_end_matches('.').eq_ignore_ascii_case(SING_MUX_MAGIC_DOMAIN)
}

/// Combined QUIC `(RecvStream, SendStream)` adapter implementing Tokio `AsyncRead + AsyncWrite`.
pub struct QuicBiIo {
    pub recv: quinn::RecvStream,
    pub send: quinn::SendStream,
}

impl AsyncRead for QuicBiIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicBiIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.send).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => Poll::Ready(Ok(n)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, err))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

/// Encodes a SOCKS5 target address (`[atyp: 0x01|0x03|0x04][addr][port: u16be]`).
///
/// # Errors
/// Returns an error if a domain name is empty or exceeds 255 bytes.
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
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty domain"));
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
/// Returns an error if reading fails or the SOCKS5 address frame is invalid.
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
                return Err(io::Error::new(io::ErrorKind::InvalidData, "empty SOCKS5 domain"));
            }
            let mut raw = vec![0u8; len];
            reader.read_exact(&mut raw).await?;
            let text = String::from_utf8(raw)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 domain"))?;
            let domain = DomainName::new(text)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid domain"))?;
            Host::Domain(domain)
        }
        0x04 => {
            let mut octets = [0u8; 16];
            reader.read_exact(&mut octets).await?;
            Host::Ip(IpAddr::V6(Ipv6Addr::from(octets)).to_canonical())
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported SOCKS5 ATYP in sing-UoT",
            ));
        }
    };
    let port = reader.read_u16().await?;
    Ok(Destination::new(Network::Udp, host, port))
}

/// Encodes `sing/common/uot` `AddrParser` target (`[atyp: 0x00|0x01|0x02][addr][port: u16be]`).
///
/// # Errors
/// Returns an error if a domain name is empty or exceeds 255 bytes.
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
                io::Error::new(io::ErrorKind::InvalidInput, "UoT domain length exceeds 255")
            })?;
            if len == 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty domain"));
            }
            out.push(0x02);
            out.push(len);
            out.extend_from_slice(bytes);
        }
    }
    out.extend_from_slice(&dest.port().to_be_bytes());
    Ok(())
}

/// Decodes `sing/common/uot` `AddrParser` target (`[atyp: 0x00|0x01|0x02][addr][port: u16be]`).
///
/// # Errors
/// Returns an error if reading fails, the address type/domain is invalid, or the port is zero.
pub async fn decode_addr_parser_async<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<Destination> {
    let atyp = reader.read_u8().await?;
    let host = match atyp {
        0x00 => {
            let mut octets = [0u8; 4];
            reader.read_exact(&mut octets).await?;
            Host::Ip(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        0x01 => {
            let mut octets = [0u8; 16];
            reader.read_exact(&mut octets).await?;
            Host::Ip(IpAddr::V6(Ipv6Addr::from(octets)).to_canonical())
        }
        0x02 => {
            let len = usize::from(reader.read_u8().await?);
            if len == 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "empty UoT domain"));
            }
            let mut raw = vec![0u8; len];
            reader.read_exact(&mut raw).await?;
            let text = String::from_utf8(raw)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 domain"))?;
            let domain = DomainName::new(text)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid domain"))?;
            Host::Domain(domain)
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported AddrParser ATYP in sing-UoT",
            ));
        }
    };
    let port = reader.read_u16().await?;
    if port == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "zero port in sing-UoT"));
    }
    Ok(Destination::new(Network::Udp, host, port))
}

/// Reads one length-prefixed `sing-UoT` v2 connected UDP packet from `reader`.
///
/// # Errors
/// Returns an error if reading the length prefix or payload fails.
pub async fn read_uot_length_packet<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<Vec<u8>> {
    let len = usize::from(reader.read_u16().await?);
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(payload)
}

/// Reads one `AddrParser`-prefixed `sing-UoT` multi-target UDP packet from `reader`.
///
/// # Errors
/// Returns an error if decoding the target address or reading the payload fails.
pub async fn read_uot_multi_packet<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<(Destination, Vec<u8>)> {
    let dest = decode_addr_parser_async(reader).await?;
    let payload = read_uot_length_packet(reader).await?;
    Ok((dest, payload))
}

/// Writes one length-prefixed `sing-UoT` v2 connected UDP packet to `writer`.
///
/// # Errors
/// Returns an error if `payload` exceeds `u16::MAX` bytes or writing/flushing fails.
pub async fn write_uot_length_packet<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> io::Result<()> {
    let len = u16::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "UDP payload exceeds 64KiB"))?;
    let mut buf = Vec::with_capacity(2 + payload.len());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(payload);
    writer.write_all(&buf).await?;
    writer.flush().await
}

/// Writes one `AddrParser`-prefixed `sing-UoT` multi-target UDP packet to `writer`.
///
/// # Errors
/// Returns an error if `payload` exceeds `u16::MAX` bytes, address encoding fails, or writing/flushing fails.
pub async fn write_uot_multi_packet<W: AsyncWrite + Unpin>(
    writer: &mut W,
    dest: &Destination,
    payload: &[u8],
) -> io::Result<()> {
    let len = u16::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "UDP payload exceeds 64KiB"))?;
    let mut buf = Vec::with_capacity(64 + payload.len());
    encode_addr_parser_dest(&mut buf, dest)?;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(payload);
    writer.write_all(&buf).await?;
    writer.flush().await
}

#[cfg(test)]
mod sing_mux_root_dot_tests {
    use super::*;

    #[test]
    fn sing_mux_root_dot_variants_rejected() {
        assert!(
            is_forbidden_sing_mux_domain("sp.mux.sing-box.arpa."),
            "trailing root dot sing mux magic target must be rejected"
        );
        assert!(
            is_forbidden_sing_mux_domain("SP.MUX.SING-BOX.ARPA."),
            "trailing root dot sing mux magic target must be rejected"
        );
        assert!(
            is_forbidden_sing_mux_domain("Sp.Mux.Sing-Box.Arpa."),
            "trailing root dot sing mux magic target must be rejected"
        );
        assert!(is_forbidden_sing_mux_domain("sp.mux.sing-box.arpa"));
        assert!(is_forbidden_sing_mux_domain("SP.MUX.SING-BOX.ARPA"));
    }

    #[test]
    fn baseline_magic_and_ordinary_domains_preserved() {
        assert!(is_forbidden_sing_mux_domain("sp.mux.sing-box.arpa"));
        assert!(is_forbidden_sing_mux_domain("SP.MUX.SING-BOX.ARPA"));
        assert!(!is_forbidden_sing_mux_domain("example.com"));
        assert!(!is_forbidden_sing_mux_domain("example.com."));
        assert!(!is_forbidden_sing_mux_domain(
            "sp.mux.sing-box.arpa.example"
        ));
        assert!(!is_forbidden_sing_mux_domain("xsp.mux.sing-box.arpa"));
        assert!(!is_forbidden_sing_mux_domain("sp.mux.sing-box.arp"));
        assert!(!is_forbidden_sing_mux_domain("sp.mux.sing-box.arpa "));
        assert!(!is_forbidden_sing_mux_domain("sp.udp-over-tcp.arpa"));
        assert!(!is_forbidden_sing_mux_domain("sp.v2.udp-over-tcp.arpa"));
    }
}
