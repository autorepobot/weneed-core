// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

fn max_domain_text() -> String {
    let mut text = String::with_capacity(253);
    for index in 0..127 {
        if index != 0 {
            text.push('.');
        }
        text.push('a');
    }
    text
}

fn append_a_rr(out: &mut Vec<u8>, owner: &[u8], ip: [u8; 4]) {
    out.extend_from_slice(owner);
    out.extend_from_slice(&1_u16.to_be_bytes());
    out.extend_from_slice(&1_u16.to_be_bytes());
    out.extend_from_slice(&300_u32.to_be_bytes());
    out.extend_from_slice(&4_u16.to_be_bytes());
    out.extend_from_slice(&ip);
}

fn chained_owner_packet(query_bytes: &[u8]) -> Vec<u8> {
    let mut packet = Vec::new();
    packet.extend_from_slice(&query_bytes[..2]);
    packet.extend_from_slice(&0x8180_u16.to_be_bytes());
    packet.extend_from_slice(&1_u16.to_be_bytes());
    packet.extend_from_slice(&2_u16.to_be_bytes());
    packet.extend_from_slice(&0_u16.to_be_bytes());
    packet.extend_from_slice(&0_u16.to_be_bytes());
    packet.extend_from_slice(&query_bytes[12..]);
    append_a_rr(&mut packet, &[0xc0, 0x0c], [192, 0, 2, 1]);
    append_a_rr(&mut packet, &[0xc1, 0x0f], [192, 0, 2, 2]);
    packet
}

#[test]
fn parses_pointer_chain_max_length_names_in_responses() {
    let domain = max_domain_text();
    let built = build_dns_query(&domain, QueryFamily::Ipv4, 0x1234);
    assert!(
        built.is_ok(),
        "compressed max-length domain name must parse across pointer chains"
    );
    let Ok(query) = built else {
        return;
    };
    let packet = chained_owner_packet(&query.bytes);
    let parsed = parse_dns_response_details_bounded(&packet, &query, MAX_DNS_MESSAGE_BYTES);
    assert!(
        parsed.is_ok_and(|answer| {
            answer.rcode == 0
                && answer.addresses.len() == 2
                && answer.addresses.first() == Some(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
                && answer.addresses.get(1) == Some(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)))
        }),
        "compressed max-length domain name must parse across pointer chains"
    );
    let mut name_cursor = packet.len() - 16;
    let owner_name = parse_name(&packet, &mut name_cursor);
    assert!(
        owner_name.is_ok_and(|value| value == domain),
        "compressed max-length domain name must parse across pointer chains"
    );
}

#[test]
fn parses_standard_compressed_and_uncompressed_names_in_responses() {
    let first = build_dns_query("MiXeD.Example.COM", QueryFamily::Ipv4, 0x2345);
    assert!(first.is_ok(), "mixed-case control query must build");
    let Ok(query_one) = first else {
        return;
    };
    let mut mixed_question = query_one.bytes[12..].to_vec();
    for byte in &mut mixed_question {
        byte.make_ascii_uppercase();
    }
    let mut mixed_packet = Vec::new();
    mixed_packet.extend_from_slice(&query_one.bytes[..2]);
    mixed_packet.extend_from_slice(&0x8180_u16.to_be_bytes());
    mixed_packet.extend_from_slice(&1_u16.to_be_bytes());
    mixed_packet.extend_from_slice(&1_u16.to_be_bytes());
    mixed_packet.extend_from_slice(&0_u16.to_be_bytes());
    mixed_packet.extend_from_slice(&0_u16.to_be_bytes());
    mixed_packet.extend_from_slice(&mixed_question);
    append_a_rr(&mut mixed_packet, &[0xc0, 0x0c], [192, 0, 2, 10]);
    let mixed_ok =
        parse_dns_response_details_bounded(&mixed_packet, &query_one, MAX_DNS_MESSAGE_BYTES)
            .is_ok_and(|answer| {
                answer.rcode == 0 && answer.addresses == [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))]
            });
    assert!(
        mixed_ok,
        "mixed-case one-hop compressed response must parse"
    );

    let long_domain = max_domain_text();
    let second = build_dns_query(&long_domain, QueryFamily::Ipv4, 0x3456);
    assert!(second.is_ok(), "max-length control query must build");
    let Ok(query_two) = second else {
        return;
    };
    let mut long_packet = Vec::new();
    long_packet.extend_from_slice(&query_two.bytes[..2]);
    long_packet.extend_from_slice(&0x8180_u16.to_be_bytes());
    long_packet.extend_from_slice(&1_u16.to_be_bytes());
    long_packet.extend_from_slice(&1_u16.to_be_bytes());
    long_packet.extend_from_slice(&0_u16.to_be_bytes());
    long_packet.extend_from_slice(&0_u16.to_be_bytes());
    long_packet.extend_from_slice(&query_two.bytes[12..]);
    append_a_rr(&mut long_packet, &[0xc0, 0x0c], [192, 0, 2, 20]);
    let long_ok =
        parse_dns_response_details_bounded(&long_packet, &query_two, MAX_DNS_MESSAGE_BYTES)
            .is_ok_and(|answer| {
                answer.rcode == 0 && answer.addresses == [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20))]
            });
    assert!(long_ok, "one-hop max-length compressed response must parse");
}
