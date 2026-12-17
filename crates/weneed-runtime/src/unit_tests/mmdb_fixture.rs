// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Small `MaxMind` v2 IPv4 ASN image shared by rule selection and logging tests.

use std::net::Ipv4Addr;

fn ctrl(type_id: u8, len: usize, out: &mut Vec<u8>) {
    if len < 29 {
        out.push((type_id << 5) | u8::try_from(len).expect("short field length"));
    } else {
        out.push((type_id << 5) | 0x1d);
        out.push(u8::try_from(len - 29).expect("one-byte extended length"));
    }
}

fn push_str(s: &str, out: &mut Vec<u8>) {
    ctrl(2, s.len(), out);
    out.extend_from_slice(s.as_bytes());
}

fn push_u16(val: u16, out: &mut Vec<u8>) {
    let be = val.to_be_bytes();
    let start = be.iter().position(|b| *b != 0).unwrap_or(be.len());
    ctrl(5, be.len() - start, out);
    out.extend_from_slice(&be[start..]);
}

fn push_u32(val: u32, out: &mut Vec<u8>) {
    let be = val.to_be_bytes();
    let start = be.iter().position(|b| *b != 0).unwrap_or(be.len());
    ctrl(6, be.len() - start, out);
    out.extend_from_slice(&be[start..]);
}

pub(crate) fn ipv4_asn(ip: Ipv4Addr, asn: u32, org: &str) -> Vec<u8> {
    let mut buf = Vec::new();
    let node_count = 32u32;
    for depth in 0..node_count {
        let bit = (u32::from(ip) >> (31 - depth)) & 1;
        let next = if depth == 31 {
            node_count + 16
        } else {
            depth + 1
        };
        for branch in 0..2 {
            let child = if branch == bit { next } else { node_count };
            buf.extend_from_slice(&child.to_be_bytes()[1..]);
        }
    }
    buf.extend_from_slice(&[0u8; 16]);
    ctrl(7, 2, &mut buf);
    push_str("autonomous_system_number", &mut buf);
    push_u32(asn, &mut buf);
    push_str("autonomous_system_organization", &mut buf);
    push_str(org, &mut buf);
    buf.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
    ctrl(7, 9, &mut buf);
    push_str("binary_format_major_version", &mut buf);
    push_u16(2, &mut buf);
    push_str("binary_format_minor_version", &mut buf);
    push_u16(0, &mut buf);
    push_str("build_epoch", &mut buf);
    ctrl(0, 1, &mut buf);
    buf.extend_from_slice(&[2, 1]);
    push_str("database_type", &mut buf);
    push_str("GeoLite2-ASN", &mut buf);
    push_str("description", &mut buf);
    ctrl(7, 1, &mut buf);
    push_str("en", &mut buf);
    push_str("test", &mut buf);
    push_str("ip_version", &mut buf);
    push_u16(4, &mut buf);
    push_str("languages", &mut buf);
    ctrl(0, 1, &mut buf);
    buf.push(4);
    push_str("en", &mut buf);
    push_str("node_count", &mut buf);
    push_u32(node_count, &mut buf);
    push_str("record_size", &mut buf);
    push_u16(24, &mut buf);
    buf
}
