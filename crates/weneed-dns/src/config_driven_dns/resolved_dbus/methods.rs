// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Typed system resolver method bodies and property values.

use super::wire::{Endian, WireReader, WireWriter};
use std::io;

type LinkDnsEntry = (i32, Vec<u8>);
type LinkDnsExEntry = (i32, Vec<u8>, u16, String);
pub(super) type ResolvedHostAddr = (i32, i32, Vec<u8>);
pub(super) type ResolvedRecordEntry = (i32, u16, u16, Vec<u8>);

pub(super) fn encode_request_name_body(name: &str, flags: u32) -> io::Result<Vec<u8>> {
    let mut w = WireWriter::new();
    w.write_string(name)?;
    w.write_u32(flags);
    Ok(w.finish())
}

pub(super) fn decode_set_link_dns_body(
    endian: Endian,
    body: &[u8],
) -> io::Result<(i32, Vec<LinkDnsEntry>)> {
    let mut r = WireReader::new(endian, body);
    let ifindex = r.read_i32()?;
    let servers = r.read_array(8, |ar| {
        ar.read_struct(|sr| {
            let family = sr.read_i32()?;
            let bytes = sr.read_byte_array()?;
            Ok((family, bytes))
        })
    })?;
    Ok((ifindex, servers))
}

pub(super) fn decode_set_link_dns_ex_body(
    endian: Endian,
    body: &[u8],
) -> io::Result<(i32, Vec<LinkDnsExEntry>)> {
    let mut r = WireReader::new(endian, body);
    let ifindex = r.read_i32()?;
    let servers = r.read_array(8, |ar| {
        ar.read_struct(|sr| {
            let family = sr.read_i32()?;
            let bytes = sr.read_byte_array()?;
            let port = sr.read_u16()?;
            let name = sr.read_string()?;
            Ok((family, bytes, port, name))
        })
    })?;
    Ok((ifindex, servers))
}

pub(super) fn decode_set_link_domains_body(
    endian: Endian,
    body: &[u8],
) -> io::Result<(i32, Vec<(String, bool)>)> {
    let mut r = WireReader::new(endian, body);
    let ifindex = r.read_i32()?;
    let domains = r.read_array(8, |ar| {
        ar.read_struct(|sr| {
            let domain = sr.read_string()?;
            let routing_only = sr.read_bool()?;
            Ok((domain, routing_only))
        })
    })?;
    Ok((ifindex, domains))
}

pub(super) fn decode_set_link_default_route_body(
    endian: Endian,
    body: &[u8],
) -> io::Result<(i32, bool)> {
    let mut r = WireReader::new(endian, body);
    Ok((r.read_i32()?, r.read_bool()?))
}

pub(super) fn decode_set_link_string_body(
    endian: Endian,
    body: &[u8],
) -> io::Result<(i32, String)> {
    let mut r = WireReader::new(endian, body);
    Ok((r.read_i32()?, r.read_string()?))
}

pub(super) fn decode_resolve_hostname_body(
    endian: Endian,
    body: &[u8],
) -> io::Result<(i32, String, i32, u64)> {
    let mut r = WireReader::new(endian, body);
    Ok((
        r.read_i32()?,
        r.read_string()?,
        r.read_i32()?,
        r.read_u64()?,
    ))
}

pub(super) fn encode_resolve_hostname_reply(
    addrs: &[ResolvedHostAddr],
    canonical: &str,
    flags: u64,
) -> io::Result<Vec<u8>> {
    let mut w = WireWriter::new();
    w.write_array(8, |aw| {
        for (ifindex, family, bytes) in addrs {
            aw.write_struct(|sw| {
                sw.write_i32(*ifindex);
                sw.write_i32(*family);
                sw.write_byte_array(bytes)
            })?;
        }
        Ok(())
    })?;
    w.write_string(canonical)?;
    w.write_u64(flags);
    Ok(w.finish())
}

pub(super) fn decode_resolve_record_body(
    endian: Endian,
    body: &[u8],
) -> io::Result<(i32, String, u16, u16, u64)> {
    let mut r = WireReader::new(endian, body);
    Ok((
        r.read_i32()?,
        r.read_string()?,
        r.read_u16()?,
        r.read_u16()?,
        r.read_u64()?,
    ))
}

pub(super) fn encode_resolve_record_reply(
    records: &[ResolvedRecordEntry],
    flags: u64,
) -> io::Result<Vec<u8>> {
    let mut w = WireWriter::new();
    w.write_array(8, |aw| {
        for (ifindex, class, rtype, rr_wire) in records {
            aw.write_struct(|sw| {
                sw.write_i32(*ifindex);
                sw.write_u16(*class);
                sw.write_u16(*rtype);
                sw.write_byte_array(rr_wire)
            })?;
        }
        Ok(())
    })?;
    w.write_u64(flags);
    Ok(w.finish())
}

pub(super) fn decode_record_result(
    endian: Endian,
    body: &[u8],
) -> io::Result<(Vec<ResolvedRecordEntry>, u64)> {
    let mut r = WireReader::new(endian, body);
    let records = r.read_array(8, |er| {
        er.read_struct(|sr| {
            Ok((
                sr.read_i32()?,
                sr.read_u16()?,
                sr.read_u16()?,
                sr.read_byte_array()?,
            ))
        })
    })?;
    let out_flags = r.read_u64()?;
    Ok((records, out_flags))
}

pub(super) fn decode_hostname_result(
    endian: Endian,
    body: &[u8],
) -> io::Result<(Vec<ResolvedHostAddr>, String, u64)> {
    let mut r = WireReader::new(endian, body);
    let addrs = r.read_array(8, |er| {
        er.read_struct(|sr| Ok((sr.read_i32()?, sr.read_i32()?, sr.read_byte_array()?)))
    })?;
    let canonical = r.read_string()?;
    let out_flags = r.read_u64()?;
    Ok((addrs, canonical, out_flags))
}

pub(super) fn decode_domains(endian: Endian, body: &[u8]) -> io::Result<Vec<(i32, String, bool)>> {
    let mut r = WireReader::new(endian, body);
    let sig = r.read_signature()?;
    if sig != "a(isb)" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected Domains property signature: {sig}"),
        ));
    }
    r.read_array(8, |er| {
        er.read_struct(|sr| Ok((sr.read_i32()?, sr.read_string()?, sr.read_bool()?)))
    })
}

pub(super) fn decode_dns(
    endian: Endian,
    body: &[u8],
) -> io::Result<Vec<(i32, std::net::IpAddr, u16)>> {
    let mut r = WireReader::new(endian, body);
    if r.read_signature()? != "a(iiay)" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected DNS property signature",
        ));
    }
    let rows = r.read_array(8, |er| {
        er.read_struct(|sr| Ok((sr.read_i32()?, sr.read_i32()?, sr.read_byte_array()?)))
    })?;
    let mut out = Vec::new();
    for (ifindex, family, bytes) in rows {
        if let Some(ip) = decode_dbus_ip(family, &bytes) {
            out.push((ifindex, ip, 53));
        }
    }
    Ok(out)
}

type DnsRows = Vec<(i32, std::net::IpAddr, u16)>;
/// A different property type permits legacy DNS. An incomplete `DNSEx`
/// reply is an I/O error and must not trigger a different lookup.
pub(super) fn decode_dns_ex(endian: Endian, body: &[u8]) -> io::Result<Option<DnsRows>> {
    let mut r = WireReader::new(endian, body);
    if r.read_signature()? != "a(iiayqs)" {
        return Ok(None);
    }
    let rows = r.read_array(8, |er| {
        er.read_struct(|sr| {
            Ok((
                sr.read_i32()?,
                sr.read_i32()?,
                sr.read_byte_array()?,
                sr.read_u16()?,
                sr.read_string()?,
            ))
        })
    })?;
    let mut out = Vec::new();
    for (ifindex, family, bytes, port, _) in rows {
        if let Some(ip) = decode_dbus_ip(family, &bytes) {
            out.push((ifindex, ip, if port == 0 { 53 } else { port }));
        }
    }
    Ok(Some(out))
}
fn decode_dbus_ip(family: i32, bytes: &[u8]) -> Option<std::net::IpAddr> {
    match (family, bytes.len()) {
        (2, 4) => Some(std::net::IpAddr::V4(std::net::Ipv4Addr::from(
            <[u8; 4]>::try_from(bytes).ok()?,
        ))),
        (10, 16) => Some(std::net::IpAddr::V6(std::net::Ipv6Addr::from(
            <[u8; 16]>::try_from(bytes).ok()?,
        ))),
        _ => None,
    }
}
