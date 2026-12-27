// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{format_mac_address, parse_hex_mac12, parse_mac_address};

#[test]
fn rejects_signed_hex_octets_and_accepts_uppercase_hex() {
    for raw in [
        "+1:02:03:04:05:06",
        "aa:bb:cc:dd:ee:+f",
        "+a:+b:+c:+d:+e:+f",
        "+1-02-03-04-05-06",
        "+a+b.+c+d.+e+f",
        "+a1b.+c2d.+e3f",
    ] {
        assert!(
            parse_mac_address(raw).is_none(),
            "MAC parser must enforce strict IEEE 802 hex pair format"
        );
    }
    assert!(
        parse_hex_mac12("+a0123456789").is_none(),
        "MAC parser must enforce strict IEEE 802 hex pair format"
    );
    assert!(
        parse_mac_address("AA:BB:CC:DD:EE:0F") == Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f]),
        "MAC parser must enforce strict IEEE 802 hex pair format"
    );
    assert!(
        parse_mac_address("0A:1B:2C:3D:4E:5F") == Some([0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f]),
        "MAC parser must enforce strict IEEE 802 hex pair format"
    );
}

#[test]
fn parses_standard_mac_formats_and_formats_canonically() {
    let expected = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
    assert!(
        parse_mac_address("aa:bb:cc:dd:ee:01") == Some(expected),
        "lowercase colon MAC must parse"
    );
    assert!(
        parse_mac_address("  aa-bb-cc-dd-ee-01  ") == Some(expected),
        "dash MAC with outer whitespace must parse"
    );
    assert!(
        parse_mac_address("aabb.ccdd.ee01") == Some(expected),
        "cisco dotted MAC must parse"
    );
    assert!(
        format_mac_address(expected) == "aa:bb:cc:dd:ee:01",
        "MAC formatter must emit lowercase colon hex"
    );
    assert!(
        parse_mac_address("aa:bb:cc:dd:ee:1").is_none(),
        "short octet MAC must stay rejected"
    );
    assert!(
        parse_mac_address("aa:bb-cc:dd:ee:01").is_none(),
        "mixed separator MAC must stay rejected"
    );
}
