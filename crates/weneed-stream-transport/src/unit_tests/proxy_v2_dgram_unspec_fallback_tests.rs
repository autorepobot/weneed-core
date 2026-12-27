// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

fn push_port_be(out: &mut Vec<u8>, port: u16) {
    out.extend_from_slice(&port.to_be_bytes());
}

fn make_v4_dgram_block() -> Vec<u8> {
    let mut body = vec![192_u8, 0, 2, 10, 198, 51, 100, 20];
    push_port_be(&mut body, 40_000);
    push_port_be(&mut body, 53);
    body
}

fn make_v6_dgram_block() -> Vec<u8> {
    let mut body = Vec::with_capacity(36);
    body.extend_from_slice(&std::net::Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1).octets());
    body.extend_from_slice(&std::net::Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 2).octets());
    push_port_be(&mut body, 53_000);
    push_port_be(&mut body, 443);
    body
}

#[test]
fn proxy_v2_dgram_valid_combinations_fall_back_to_unspec() {
    let first_payload = make_v4_dgram_block();
    assert!(
        matches!(
            parse_v2_payload(1, 0x12, &first_payload),
            Ok(ParsedProxyHeader::UnverifiedLocal)
        ),
        "proxy-v2-dgram-must-fall-back-to-unspec"
    );
    let second_payload = make_v6_dgram_block();
    assert!(
        matches!(
            parse_v2_payload(1, 0x22, &second_payload),
            Ok(ParsedProxyHeader::UnverifiedLocal)
        ),
        "proxy-v2-dgram-must-fall-back-to-unspec"
    );
    let mut tlv_payload = make_v4_dgram_block();
    tlv_payload.extend_from_slice(&[0x04_u8, 0x00, 0x00]);
    assert!(
        matches!(
            parse_v2_payload(1, 0x12, &tlv_payload),
            Ok(ParsedProxyHeader::UnverifiedLocal)
        ),
        "proxy-v2-dgram-must-fall-back-to-unspec"
    );
}

#[test]
fn proxy_v2_existing_families_and_partial_headers_stay_unchanged() {
    assert!(
        matches!(
            parse_v2_payload(1, 0x00, &[]),
            Ok(ParsedProxyHeader::UnverifiedLocal)
        ),
        "unspec family header must stay accepted"
    );
    assert!(
        matches!(
            parse_v2_payload(1, 0x31, &[0_u8; 216]),
            Ok(ParsedProxyHeader::UnverifiedLocal)
        ),
        "unix stream address block must stay accepted"
    );
    assert!(
        parse_v2_payload(1, 0x32, &[0_u8; 215]).is_err(),
        "short unix datagram block must stay rejected"
    );
    assert!(
        parse_v2_payload(1, 0x12, &[0_u8; 11]).is_err(),
        "short ipv4 dgram address block must stay rejected"
    );
    assert!(
        parse_v2_payload(1, 0x22, &[0_u8; 35]).is_err(),
        "short ipv6 dgram address block must stay rejected"
    );
    let expected_v4 = ParsedProxyHeader::Address {
        src: std::net::SocketAddr::from(([192_u8, 0, 2, 10], 40_000)),
        dst: std::net::SocketAddr::from(([198_u8, 51, 100, 20], 53)),
    };
    assert!(
        parse_v2_payload(1, 0x11, &make_v4_dgram_block()).is_ok_and(|hdr| hdr == expected_v4),
        "ipv4 tcp address mapping must stay unchanged"
    );
    assert!(
        parse_v2_payload(1, 0x41, &[0_u8; 64]).is_err(),
        "unknown address family nibble must stay rejected"
    );
    assert!(
        parse_v2_payload(1, 0x13, &[0_u8; 64]).is_err(),
        "unknown transport protocol nibble must stay rejected"
    );
    assert!(
        matches!(
            parse_v2_payload(0, 0x12, &[1_u8, 2_u8]),
            Ok(ParsedProxyHeader::UnverifiedLocal)
        ),
        "local command must still ignore family"
    );
}
