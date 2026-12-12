// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use weneed_vless_wire::{
    Address, Command, Destination, HeaderAddons, RequestHeader, VISION_FLOW, decode_datagram,
    decode_request, decode_response, encode_datagram, encode_request, encode_response,
};

const USER_ID: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];

#[test]
fn rust_headers_match_golden_encoder_byte_for_byte() {
    let empty = HeaderAddons::default();
    let vision = HeaderAddons {
        flow: VISION_FLOW.to_owned(),
        seed: vec![1, 2, 3],
    };
    let cases = [
        (
            "tcp-domain",
            request(
                Command::Tcp,
                Some(destination(
                    443,
                    Address::Domain("www.example.com".to_owned()),
                )),
                empty.clone(),
            ),
        ),
        (
            "tcp-ipv4",
            request(
                Command::Tcp,
                Some(destination(80, Address::Ipv4(Ipv4Addr::new(1, 2, 3, 4)))),
                empty.clone(),
            ),
        ),
        (
            "udp-ipv6",
            request(
                Command::Udp,
                Some(destination(
                    53,
                    Address::Ipv6("2001:db8::1".parse::<Ipv6Addr>().unwrap()),
                )),
                empty.clone(),
            ),
        ),
        ("mux", request(Command::Mux, None, empty.clone())),
        ("reverse", request(Command::Reverse, None, empty)),
        (
            "vision-tcp",
            request(
                Command::Tcp,
                Some(destination(
                    8443,
                    Address::Domain("vision.example".to_owned()),
                )),
                vision,
            ),
        ),
    ];

    for (name, expected) in cases {
        let fixture = fixture(name);
        let mut encoded = Vec::new();
        encode_request(&mut encoded, &expected).unwrap();
        assert_eq!(encoded, fixture, "encoder mismatch for {name}");
        assert_eq!(
            decode_request(&mut fixture.as_slice()).unwrap(),
            expected,
            "decoder mismatch for {name}"
        );

        let mut with_payload = fixture;
        with_payload.extend_from_slice(b"payload");
        let mut reader = with_payload.as_slice();
        assert_eq!(decode_request(&mut reader).unwrap(), expected);
        assert_eq!(reader, b"payload", "decoder consumed payload for {name}");
    }
}

#[test]
fn every_golden_fixture_rejects_every_proper_prefix() {
    for name in [
        "tcp-domain",
        "tcp-ipv4",
        "udp-ipv6",
        "mux",
        "reverse",
        "vision-tcp",
    ] {
        let wire = fixture(name);
        for end in 0..wire.len() {
            assert!(
                decode_request(&mut &wire[..end]).is_err(),
                "request {name} accepted prefix {end}"
            );
        }
    }

    for name in ["response-empty", "response-vision"] {
        let wire = fixture(name);
        for end in 0..wire.len() {
            assert!(
                decode_response(&mut &wire[..end]).is_err(),
                "response {name} accepted prefix {end}"
            );
        }
    }

    let wire = fixture("udp-packet");
    for end in 0..wire.len() {
        assert!(
            decode_datagram(&mut &wire[..end]).is_err(),
            "UDP frame accepted prefix {end}"
        );
    }
}

#[test]
fn rust_request_semantics_match_golden_decoder() {
    for line in include_str!("../fixtures/golden-request-decode.txt").lines() {
        let (name, fixture) = line.split_once('=').expect("fixture has a name");
        let (wire, outcome) = fixture.split_once('|').expect("fixture has an outcome");
        let fields = outcome
            .strip_prefix("ok:")
            .expect("valid request fixture decodes")
            .split(':')
            .collect::<Vec<_>>();
        assert_eq!(fields.len(), 6, "{name} fixture field count");

        let decoded = decode_request(&mut decode_hex(wire).as_slice()).unwrap();
        assert_eq!(decoded.command as u8, fields[0].parse::<u8>().unwrap());
        let destination = decoded.destination.expect("fixture carries a destination");
        let (family, display) = oracle_address(&destination.address);
        assert_eq!(family, fields[1], "{name} address family");
        assert_eq!(display.as_bytes(), decode_hex(fields[2]), "{name} address");
        assert_eq!(destination.port, fields[3].parse::<u16>().unwrap());
        assert_eq!(decoded.addons.flow.as_bytes(), decode_hex(fields[4]));
        assert_eq!(decoded.addons.seed, decode_hex(fields[5]));
    }
}

#[test]
fn rust_response_and_udp_frames_match_golden_encoder() {
    let empty = HeaderAddons::default();
    let vision = HeaderAddons {
        flow: VISION_FLOW.to_owned(),
        seed: vec![1, 2, 3],
    };

    for (name, addons) in [("response-empty", empty), ("response-vision", vision)] {
        let fixture = fixture(name);
        let mut encoded = Vec::new();
        encode_response(&mut encoded, &addons).unwrap();
        assert_eq!(encoded, fixture, "response encoder mismatch for {name}");
        assert_eq!(decode_response(&mut fixture.as_slice()).unwrap(), addons);
    }

    let fixture = fixture("udp-packet");
    let mut encoded = Vec::new();
    encode_datagram(&mut encoded, b"packet").unwrap();
    assert_eq!(encoded, fixture);
    assert_eq!(decode_datagram(&mut fixture.as_slice()).unwrap(), b"packet");
}

fn request(
    command: Command,
    destination: Option<Destination>,
    addons: HeaderAddons,
) -> RequestHeader {
    RequestHeader {
        user_id: USER_ID,
        command,
        destination,
        addons,
    }
}

fn destination(port: u16, address: Address) -> Destination {
    Destination { port, address }
}

fn fixture(name: &str) -> Vec<u8> {
    let fixtures = include_str!("../fixtures/golden-vless-v0.txt")
        .lines()
        .map(|line| line.split_once('=').expect("fixture line has a name"))
        .map(|(name, hex)| (name, decode_hex(hex)))
        .collect::<BTreeMap<_, _>>();
    fixtures.get(name).expect("fixture exists").clone()
}

fn decode_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|offset| u8::from_str_radix(&hex[offset..offset + 2], 16).unwrap())
        .collect()
}

fn oracle_address(address: &Address) -> (&'static str, String) {
    match address {
        Address::Ipv4(address) => ("ipv4", address.to_string()),
        Address::Domain(domain) => ("domain", domain.clone()),
        Address::Ipv6(address) => ("ipv6", format!("[{address}]")),
    }
}
