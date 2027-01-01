// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Message and body compatibility cases retained from the original adapter.

use super::address::{DbusTransportTarget, parse_dbus_bus_addresses};
use super::message::encode_method_call;
use super::methods::{
    decode_set_link_dns_body, decode_set_link_dns_ex_body, decode_set_link_domains_body,
    encode_resolve_hostname_reply, encode_resolve_record_reply,
};
use super::wire::{WireReader, WireWriter};
use super::*;

fn decode_wire(bytes: &[u8]) -> io::Result<DbusMessage> {
    let fixed = <[u8; 16]>::try_from(&bytes[..16]).expect("16-byte header");
    DbusMessage::decode_from_parts(fixed, &bytes[16..])
}

#[test]
fn dbus_message_header_and_empty_struct_arrays_roundtrip() {
    // D-Bus array alignment rule: an empty `a(iiay)` still emits 8-byte alignment
    // after the 4-byte `0` length prefix before the trailing `st`.
    let empty_reply =
        encode_resolve_hostname_reply(&[], "corp.example", 9).expect("valid local D-Bus fixture");
    // Offset 0..4: len=0, 4..8: zero pad to 8, 8..25: "corp.example" (4+12+1=17),
    // 25..32: zero pad to 8, 32..40: u64=9 => 40 bytes total.
    assert_eq!(empty_reply.len(), 40);
    assert_eq!(&empty_reply[..8], &[0; 8]);
    let mut r = WireReader::new(Endian::Little, &empty_reply);
    let addrs = r
        .read_array(8, |ar| {
            ar.read_struct(|sr| Ok((sr.read_i32()?, sr.read_i32()?, sr.read_byte_array()?)))
        })
        .expect("valid local D-Bus fixture");
    assert_eq!(addrs, Vec::<(i32, i32, Vec<u8>)>::new());
    assert_eq!(
        r.read_string().expect("valid local D-Bus fixture"),
        "corp.example"
    );
    assert_eq!(r.read_u64().expect("valid local D-Bus fixture"), 9);
}

#[test]
fn dbus_set_link_dns_and_domains_encode_decode_roundtrip() {
    let mut w = WireWriter::new();
    w.write_i32(7);
    w.write_array(8, |aw| {
        aw.write_struct(|sw| {
            sw.write_i32(2);
            sw.write_byte_array(&[10, 20, 0, 2])
        })?;
        aw.write_struct(|sw| {
            sw.write_i32(10);
            sw.write_byte_array(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        })
    })
    .expect("valid local D-Bus fixture");
    let raw = encode_method_call(
        42,
        "org.freedesktop.resolve1",
        "/org/freedesktop/resolve1",
        "org.freedesktop.resolve1.Manager",
        "SetLinkDNS",
        Some("ia(iay)"),
        w.finish(),
    )
    .expect("valid local D-Bus fixture");
    let decoded = decode_wire(&raw).expect("valid local D-Bus fixture");
    assert_eq!(decoded.serial, 42);
    assert_eq!(decoded.fields.member.as_deref(), Some("SetLinkDNS"));
    let (ifindex, entries) =
        decode_set_link_dns_body(decoded.endian, &decoded.body).expect("valid local D-Bus fixture");
    assert_eq!(ifindex, 7);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0], (2, vec![10, 20, 0, 2]));
    assert_eq!(entries[1].0, 10);

    let mut wd = WireWriter::new();
    wd.write_i32(7);
    wd.write_array(8, |aw| {
        aw.write_struct(|sw| {
            sw.write_string("corp.internal")?;
            sw.write_bool(true);
            Ok(())
        })
    })
    .expect("valid local D-Bus fixture");
    let (d_ifindex, doms) = decode_set_link_domains_body(Endian::Little, &wd.finish())
        .expect("valid local D-Bus fixture");
    assert_eq!(d_ifindex, 7);
    assert_eq!(doms, vec![("corp.internal".to_owned(), true)]);

    let mut empty_dom = WireWriter::new();
    empty_dom.write_i32(7);
    empty_dom
        .write_array(8, |_| Ok(()))
        .expect("valid local D-Bus fixture");
    let (ed_ifindex, edoms) = decode_set_link_domains_body(Endian::Little, &empty_dom.finish())
        .expect("valid local D-Bus fixture");
    assert_eq!(ed_ifindex, 7);
    assert_eq!(edoms, Vec::<(String, bool)>::new());
}

#[test]
fn dbus_resolve_record_and_dns_ex_and_address_parser() {
    let rr = vec![
        3, b'f', b'o', b'o', 0, 0, 16, 0, 1, 0, 0, 0, 60, 0, 4, 3, b'b', b'a', b'r',
    ];
    let encoded = encode_resolve_record_reply(&[(3, 1, 16, rr.clone())], 1)
        .expect("valid local D-Bus fixture");
    let mut r = WireReader::new(Endian::Little, &encoded);
    let records = r
        .read_array(8, |ar| {
            ar.read_struct(|sr| {
                Ok((
                    sr.read_i32()?,
                    sr.read_u16()?,
                    sr.read_u16()?,
                    sr.read_byte_array()?,
                ))
            })
        })
        .expect("valid local D-Bus fixture");
    assert_eq!(records, vec![(3, 1, 16, rr)]);
    assert_eq!(r.read_u64().expect("valid local D-Bus fixture"), 1);

    let mut wex = WireWriter::new();
    wex.write_i32(5);
    wex.write_array(8, |aw| {
        aw.write_struct(|sw| {
            sw.write_i32(2);
            sw.write_byte_array(&[1, 1, 1, 1])?;
            sw.write_u16(853);
            sw.write_string("cloudflare-dns.com")
        })
    })
    .expect("valid local D-Bus fixture");
    let (ex_if, ex_entries) = decode_set_link_dns_ex_body(Endian::Little, &wex.finish())
        .expect("valid local D-Bus fixture");
    assert_eq!(ex_if, 5);
    assert_eq!(
        ex_entries,
        vec![(2, vec![1, 1, 1, 1], 853, "cloudflare-dns.com".to_owned())]
    );

    let parsed = parse_dbus_bus_addresses(
        "tcp:host=127.0.0.1;unix:path=/tmp/test%20bus.sock,guid=1234;unix:abstract=/tmp/dbus-abs",
    );
    assert_eq!(
        parsed,
        vec![
            DbusTransportTarget::UnixPath("/tmp/test bus.sock".to_owned()),
            DbusTransportTarget::UnixAbstract("/tmp/dbus-abs".to_owned()),
        ]
    );
}

#[test]
fn dbus_flags_confirm_dnssec_authenticated_enforces_exact_provenance() {
    // Positive cases: DNSSEC-authenticated unicast DNS (direct, cached, trust anchor).
    assert!(dbus_flags_confirm_dnssec_authenticated(
        SD_RESOLVED_DNS | SD_RESOLVED_AUTHENTICATED
    ));
    assert!(dbus_flags_confirm_dnssec_authenticated(
        SD_RESOLVED_DNS | SD_RESOLVED_AUTHENTICATED | SD_RESOLVED_FROM_NETWORK
    ));
    assert!(dbus_flags_confirm_dnssec_authenticated(
        SD_RESOLVED_DNS | SD_RESOLVED_AUTHENTICATED | SD_RESOLVED_FROM_CACHE
    ));
    assert!(dbus_flags_confirm_dnssec_authenticated(
        SD_RESOLVED_DNS | SD_RESOLVED_AUTHENTICATED | SD_RESOLVED_FROM_TRUST_ANCHOR
    ));

    // Negative cases: unauthenticated, bit-0-only (SD_RESOLVED_DNS without AUTHENTICATED),
    // missing SD_RESOLVED_DNS, local/synthetic/zone/LLMNR/mDNS provenance.
    assert!(!dbus_flags_confirm_dnssec_authenticated(0));
    assert!(!dbus_flags_confirm_dnssec_authenticated(SD_RESOLVED_DNS));
    assert!(!dbus_flags_confirm_dnssec_authenticated(
        SD_RESOLVED_AUTHENTICATED
    ));
    assert!(!dbus_flags_confirm_dnssec_authenticated(
        SD_RESOLVED_DNS | SD_RESOLVED_AUTHENTICATED | SD_RESOLVED_SYNTHETIC
    ));
    assert!(!dbus_flags_confirm_dnssec_authenticated(
        SD_RESOLVED_DNS | SD_RESOLVED_AUTHENTICATED | SD_RESOLVED_FROM_ZONE
    ));
    assert!(!dbus_flags_confirm_dnssec_authenticated(
        SD_RESOLVED_DNS | SD_RESOLVED_AUTHENTICATED | SD_RESOLVED_MDNS_IPV4
    ));
    assert!(!dbus_flags_confirm_dnssec_authenticated(
        SD_RESOLVED_DNS | SD_RESOLVED_AUTHENTICATED | SD_RESOLVED_MDNS_IPV6
    ));
    assert!(!dbus_flags_confirm_dnssec_authenticated(
        SD_RESOLVED_DNS | SD_RESOLVED_AUTHENTICATED | SD_RESOLVED_LLMNR_IPV4
    ));
    assert!(!dbus_flags_confirm_dnssec_authenticated(
        SD_RESOLVED_DNS | SD_RESOLVED_AUTHENTICATED | SD_RESOLVED_LLMNR_IPV6
    ));

    // Server-side reply flag encoder parity.
    assert_eq!(encode_dbus_reply_flags(false), SD_RESOLVED_DNS);
    assert!(!dbus_flags_confirm_dnssec_authenticated(
        encode_dbus_reply_flags(false)
    ));
    assert_eq!(
        encode_dbus_reply_flags(true),
        SD_RESOLVED_DNS | SD_RESOLVED_AUTHENTICATED
    );
    assert!(dbus_flags_confirm_dnssec_authenticated(
        encode_dbus_reply_flags(true)
    ));
}
