// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

fn canonical_ip6_text(octets: &[u8; 16]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut out = String::new();
    for &byte in octets.iter().rev() {
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        out.push('.');
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push('.');
    }
    out.push_str("ip6.arpa");
    out
}

#[test]
fn rejects_malformed_ipv4_and_ipv6_arpa_labels() {
    let first_nibble_canonical =
        canonical_ip6_text(&Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x0b).octets());
    let byte_pair_canonical =
        canonical_ip6_text(&Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0xab).octets());
    let aliased_first = first_nibble_canonical.replacen("b.", "0b.", 1);
    let bled_pair = byte_pair_canonical.replacen("b.a.", "1b.a.", 1);
    let signed_label = first_nibble_canonical.replacen("b.", "+b.", 1);
    assert!(
        [
            "05.2.0.192.in-addr.arpa",
            "+5.2.0.192.in-addr.arpa",
            "00.2.0.192.in-addr.arpa"
        ]
        .iter()
        .all(|name| parse_reverse_arpa_ip(name).is_none()),
        "reverse arpa parser must reject malformed non-address labels"
    );
    assert!(
        [
            aliased_first.as_str(),
            bled_pair.as_str(),
            signed_label.as_str()
        ]
        .iter()
        .all(|name| parse_reverse_arpa_ip(name).is_none()),
        "reverse arpa parser must reject malformed non-address labels"
    );
}

#[test]
fn accepts_canonical_arpa_controls_and_rejects_short_inputs() {
    assert!(
        parse_reverse_arpa_ip("52.0.2.10.IN-ADDR.ARPA.")
            == Some(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 52))),
        "RFC 1035 IN-ADDR.ARPA example must parse to its host address"
    );
    assert!(
        parse_reverse_arpa_ip("0.0.0.0.in-addr.arpa") == Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        "zero octet single digit label must parse"
    );
    assert!(
        parse_reverse_arpa_ip("255.255.255.255.in-addr.arpa")
            == Some(IpAddr::V4(Ipv4Addr::BROADCAST)),
        "maximum octet decimal labels must parse"
    );
    let rfc_example_name =
        "b.a.9.8.7.6.5.0.4.0.0.0.3.0.0.0.2.0.0.0.1.0.0.0.0.0.0.0.1.2.3.4.ip6.arpa";
    let expected_address = Ipv6Addr::new(0x4321, 0, 1, 2, 3, 4, 0x0567, 0x89ab);
    assert!(
        parse_reverse_arpa_ip(rfc_example_name) == Some(IpAddr::V6(expected_address)),
        "RFC 3596 IP6.ARPA example must parse to its host address"
    );
    let upper_trailing = rfc_example_name.to_ascii_uppercase() + ".";
    assert!(
        parse_reverse_arpa_ip(&upper_trailing) == Some(IpAddr::V6(expected_address)),
        "uppercase hex digits and single root dot must remain accepted"
    );
    let mixed_ip = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0xab);
    let rendered_reverse = canonical_ip6_text(&mixed_ip.octets());
    assert!(
        parse_reverse_arpa_ip(&rendered_reverse) == Some(IpAddr::V6(mixed_ip)),
        "canonical single-digit nibble roundtrip must parse"
    );
    let structural_rejects = [
        "",
        ".",
        "in-addr.arpa",
        "ip6.arpa",
        ".ip6.arpa",
        ".in-addr.arpa",
        "1.2.3.in-addr.arpa",
        "1.2.3.4.5.in-addr.arpa",
        "256.2.3.4.in-addr.arpa",
        "example.com",
        "1.2.3.4.in-addr.arpa.example",
    ];
    assert!(
        structural_rejects
            .iter()
            .all(|name| parse_reverse_arpa_ip(name).is_none()),
        "short or non-reverse names must stay rejected"
    );
    let mut too_few_labels = ["0"; 31].join(".");
    too_few_labels.push_str(".ip6.arpa");
    let mut excess_nibble_name = ["0"; 33].join(".");
    excess_nibble_name.push_str(".ip6.arpa");
    assert!(
        parse_reverse_arpa_ip(&too_few_labels).is_none()
            && parse_reverse_arpa_ip(&excess_nibble_name).is_none(),
        "31 and 33 nibble labels must stay rejected"
    );
}
