// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;
use std::sync::Arc;

use weneed_vless_session::{
    Account, AccountRegistry, InboundSession, OutboundSession, RequestMetadata,
};
use weneed_vless_wire::{Address, Command, Destination, HeaderAddons, VISION_FLOW};

const USER_ID: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];

#[test]
fn account_masking_and_route_values_match_golden_vectors() {
    for line in include_str!("../fixtures/golden-account-route.txt").lines() {
        let (name, values) = line.split_once('=').expect("fixture has a name");
        let values = values.split(':').collect::<Vec<_>>();
        assert_eq!(values.len(), 3, "{name} field count");
        let sent_id = decode_id(values[0]);
        let expected_masked = decode_id(values[1]);
        let expected_route = values[2].parse::<u16>().unwrap();

        let registry = AccountRegistry::new();
        let stored = registry
            .add(Account::new(
                expected_masked,
                format!("{name}@example.com"),
                0,
                String::new(),
            ))
            .unwrap();
        let authenticated = registry.lookup_sent_id(sent_id).unwrap().unwrap();
        assert!(Arc::ptr_eq(authenticated.account(), &stored), "{name}");
        assert_eq!(
            authenticated.route_token().as_u16(),
            expected_route,
            "{name}"
        );
        assert_eq!(authenticated.sent_user_id(), sent_id, "{name}");
    }
}

#[test]
fn session_sequence_preserves_golden_header_bytes() {
    let fixtures = wire_fixtures();
    let request = RequestMetadata::new(
        Command::Tcp,
        Some(Destination {
            port: 443,
            address: Address::Domain("www.example.com".to_owned()),
        }),
        HeaderAddons::default(),
    );
    let registry = AccountRegistry::new();
    let account = registry
        .add(Account::new(
            USER_ID,
            "oracle@example.com".to_owned(),
            0,
            String::new(),
        ))
        .unwrap();

    let mut request_wire = Vec::new();
    let outbound = OutboundSession::new(account, request.clone())
        .send_request(&mut request_wire)
        .unwrap();
    assert_eq!(request_wire, fixtures["tcp-domain"]);

    let inbound = InboundSession::new()
        .read_request(&mut request_wire.as_slice(), &registry)
        .unwrap();
    assert_eq!(inbound.request(), &request);

    let mut response_wire = Vec::new();
    let inbound = inbound
        .send_response(&mut response_wire, HeaderAddons::default())
        .unwrap();
    assert_eq!(response_wire, fixtures["response-empty"]);
    assert_eq!(inbound.response_addons(), &HeaderAddons::default());

    let outbound = outbound
        .read_response(&mut response_wire.as_slice())
        .unwrap();
    assert_eq!(outbound.response_addons(), &HeaderAddons::default());
}

#[test]
fn vision_addons_remain_wire_compatible_without_enforcing_body_policy() {
    let fixtures = wire_fixtures();
    let request = RequestMetadata::new(
        Command::Tcp,
        Some(Destination {
            port: 8443,
            address: Address::Domain("vision.example".to_owned()),
        }),
        HeaderAddons {
            flow: VISION_FLOW.to_owned(),
            seed: vec![1, 2, 3],
        },
    );
    let registry = AccountRegistry::new();
    let account = registry
        .add(Account::new(
            USER_ID,
            "vision@example.com".to_owned(),
            0,
            VISION_FLOW.to_owned(),
        ))
        .unwrap();

    let mut request_wire = Vec::new();
    OutboundSession::new(account, request)
        .send_request(&mut request_wire)
        .unwrap();
    assert_eq!(request_wire, fixtures["vision-tcp"]);
}

fn wire_fixtures() -> BTreeMap<&'static str, Vec<u8>> {
    include_str!("../../weneed-vless-wire/fixtures/golden-vless-v0.txt")
        .lines()
        .map(|line| line.split_once('=').expect("fixture line has a name"))
        .map(|(name, hex)| (name, decode_hex(hex)))
        .collect()
}

fn decode_id(hex: &str) -> [u8; 16] {
    decode_hex(hex).try_into().expect("fixture ID is 16 bytes")
}

fn decode_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|offset| u8::from_str_radix(&hex[offset..offset + 2], 16).unwrap())
        .collect()
}
