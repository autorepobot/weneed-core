// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Conversions between Weneed routing/configuration types and `weneed-nowhere-wire`
//! codecs, plus streaming `Request` and `SetupResult` async I/O helpers.

use std::io;
use std::net::IpAddr;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use weneed_config_adapter::{
    NowhereMorphCipher, NowhereMorphGrade, NowhereMorphPrelude,
};
use weneed_nowhere_wire::morph::{MorphCipher, MorphGrade, MorphPreludePolicy};
use weneed_nowhere_wire::wire::{
    ADDRESS_TYPE_DOMAIN, ADDRESS_TYPE_IPV4, ADDRESS_TYPE_IPV6, FlowStart, MAX_DOMAIN_LEN,
    NowhereAddress, Request, SetupResult, WireError,
};
use weneed_routing_core::{Destination, DomainName, Host, Network};

pub(super) const fn map_morph_grade(grade: NowhereMorphGrade) -> MorphGrade {
    match grade {
        NowhereMorphGrade::Core => MorphGrade::Core,
        NowhereMorphGrade::Full => MorphGrade::Full,
    }
}

pub(super) const fn map_morph_cipher(cipher: NowhereMorphCipher) -> MorphCipher {
    match cipher {
        NowhereMorphCipher::Aes128Ctr => MorphCipher::Aes128Ctr,
        NowhereMorphCipher::ChaCha20Ietf => MorphCipher::ChaCha20Ietf,
    }
}

pub(super) const fn map_morph_prelude(prelude: NowhereMorphPrelude) -> MorphPreludePolicy {
    match prelude {
        NowhereMorphPrelude::Fade => MorphPreludePolicy::Fade,
        NowhereMorphPrelude::Low7 => MorphPreludePolicy::Low7,
        NowhereMorphPrelude::Full8 => MorphPreludePolicy::Full8,
    }
}

pub(super) fn wire_error_to_io(err: WireError) -> io::Error {
    let kind = match err {
        WireError::Incomplete => io::ErrorKind::UnexpectedEof,
        WireError::ZeroPort
        | WireError::InvalidDomain
        | WireError::Ipv6ScopeIdUnsupported
        | WireError::InvalidUdpBodyLength(_) => io::ErrorKind::InvalidInput,
        WireError::InvalidAddressType(_)
        | WireError::InvalidSetupResult(_)
        | WireError::InvalidRegistrationResult(_) => io::ErrorKind::InvalidData,
    };
    io::Error::new(kind, err)
}

pub(super) fn destination_to_nowhere_address(dest: &Destination) -> io::Result<NowhereAddress> {
    let port = dest.port();
    match dest.host() {
        Host::Ip(IpAddr::V4(ip)) => NowhereAddress::ipv4(*ip, port).map_err(wire_error_to_io),
        Host::Ip(IpAddr::V6(ip)) => NowhereAddress::ipv6(*ip, port).map_err(wire_error_to_io),
        Host::Domain(domain) => {
            NowhereAddress::domain(domain.as_str(), port).map_err(wire_error_to_io)
        }
    }
}

pub(super) fn nowhere_address_to_destination(
    address: &NowhereAddress,
    network: Network,
) -> io::Result<Destination> {
    match address {
        NowhereAddress::Ipv4(ip, port) => {
            Ok(Destination::new(network, Host::Ip(IpAddr::V4(*ip)), port.get()))
        }
        NowhereAddress::Ipv6(ip, port) => {
            Ok(Destination::new(network, Host::Ip(IpAddr::V6(*ip)), port.get()))
        }
        NowhereAddress::Domain(domain, port) => {
            let parsed = DomainName::new(domain.as_str()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid NW3 wire domain")
            })?;
            Ok(Destination::new(network, Host::Domain(parsed), port.get()))
        }
    }
}

pub(super) fn encode_tcp_request(target: &Destination) -> io::Result<Vec<u8>> {
    if target.network() != Network::Tcp {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "NW3 TCP request requires a TCP destination",
        ));
    }
    let addr = destination_to_nowhere_address(target)?;
    Ok(Request::Tcp(addr).encode_to_vec())
}

#[cfg(feature = "udp-relay")]
pub(super) fn encode_udp_request() -> Vec<u8> {
    Request::Udp.encode_to_vec()
}

/// Reads an exact NW3 `Request` from `reader` without over-reading into any
/// subsequent stream bytes.
pub(super) async fn read_request<R>(reader: &mut R, first_byte: Option<u8>) -> io::Result<Request>
where
    R: AsyncRead + Unpin,
{
    let start_byte = match first_byte {
        Some(byte) => byte,
        None => reader.read_u8().await?,
    };
    if FlowStart::decode(start_byte) == FlowStart::Udp {
        return Ok(Request::Udp);
    }

    let addr_type = reader.read_u8().await?;
    let mut raw = [0u8; 1 + 1 + MAX_DOMAIN_LEN + 2];
    raw[0] = addr_type;
    let total_len = match addr_type {
        ADDRESS_TYPE_IPV4 => {
            reader.read_exact(&mut raw[1..7]).await?;
            7
        }
        ADDRESS_TYPE_IPV6 => {
            reader.read_exact(&mut raw[1..19]).await?;
            19
        }
        ADDRESS_TYPE_DOMAIN => {
            let domain_len = usize::from(reader.read_u8().await?);
            if domain_len == 0 || domain_len > MAX_DOMAIN_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid NW3 domain length",
                ));
            }
            raw[1] = u8::try_from(domain_len).unwrap_or(0);
            let end = 2 + domain_len + 2;
            reader.read_exact(&mut raw[2..end]).await?;
            end
        }
        other => {
            return Err(wire_error_to_io(WireError::InvalidAddressType(other)));
        }
    };
    let (addr, consumed) = NowhereAddress::decode(&raw[..total_len]).map_err(wire_error_to_io)?;
    if consumed != total_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "NW3 request address length mismatch",
        ));
    }
    Ok(Request::Tcp(addr))
}

pub(super) async fn send_setup_result<W>(writer: &mut W, status: SetupResult) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    writer.write_u8(status.encode()).await?;
    writer.flush().await
}

pub(super) async fn expect_setup_ready<R>(reader: &mut R) -> io::Result<()>
where
    R: AsyncRead + Unpin,
{
    let raw = reader.read_u8().await?;
    match SetupResult::decode(raw).map_err(wire_error_to_io)? {
        SetupResult::Ready => Ok(()),
        SetupResult::InvalidRequest => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "NW3 Portal rejected invalid request",
        )),
        SetupResult::FlowLimit => Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "NW3 Portal flow limit reached",
        )),
        SetupResult::DialFailed => Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "NW3 Portal target dial failed",
        )),
        SetupResult::InternalError => Err(io::Error::other("NW3 Portal internal setup error")),
    }
}
