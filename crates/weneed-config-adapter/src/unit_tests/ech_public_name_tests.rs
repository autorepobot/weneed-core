// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

fn build_public_name_frame(raw_name: &[u8]) -> Vec<u8> {
    let Ok(name_len) = u8::try_from(raw_name.len()) else {
        return Vec::new();
    };
    let mut body = Vec::new();
    body.push(1u8);
    body.extend_from_slice(&0x0020u16.to_be_bytes());
    body.extend_from_slice(&32u16.to_be_bytes());
    body.extend_from_slice(&[7u8; 32]);
    body.extend_from_slice(&4u16.to_be_bytes());
    body.extend_from_slice(&0x0001u16.to_be_bytes());
    body.extend_from_slice(&0x0001u16.to_be_bytes());
    body.push(0u8);
    body.push(name_len);
    body.extend_from_slice(raw_name);
    body.extend_from_slice(&0u16.to_be_bytes());
    let Ok(body_len) = u16::try_from(body.len()) else {
        return Vec::new();
    };
    let mut entry = Vec::new();
    entry.extend_from_slice(&0xfe0du16.to_be_bytes());
    entry.extend_from_slice(&body_len.to_be_bytes());
    entry.extend_from_slice(&body);
    let Ok(entry_len) = u16::try_from(entry.len()) else {
        return Vec::new();
    };
    let mut frame = Vec::new();
    frame.extend_from_slice(&entry_len.to_be_bytes());
    frame.extend_from_slice(&entry);
    frame
}

#[test]
fn public_name_rejects_numeric_tld_and_utf8_idn() {
    let dotted = build_public_name_frame(b"outer.example.");
    assert!(parse_ech_config_list_public_names(&dotted).is_err());
    let digits_frame = build_public_name_frame(b"example.123");
    let hex_tld_frame = build_public_name_frame(b"example.0x1f");
    let idn_utf8_frame = build_public_name_frame(b"b\xc3\xbccher.example");
    let all_rejected = parse_ech_config_list_public_names(&digits_frame).is_err()
        && parse_ech_config_list_public_names(&hex_tld_frame).is_err()
        && parse_ech_config_list_public_names(&idn_utf8_frame).is_err();
    assert!(all_rejected, "ECH_PUBLIC_NAME_LDH_SHARED_MARKER");
}

#[test]
fn canonicalizes_uppercase_ldh_public_name() {
    let mixed_case_frame = build_public_name_frame(b"Outer-A.Example");
    let dash_prefix_frame = build_public_name_frame(b"-bad.example");
    assert!(
        parse_ech_config_list_public_names(&mixed_case_frame).is_ok_and(|items| items
            .first()
            .is_some_and(|item| item.as_ref() == "outer-a.example")),
        "ECH_PUBLIC_NAME_LDH_CONTROL_VALID"
    );
    assert!(
        parse_ech_config_list_public_names(&dash_prefix_frame).is_err(),
        "ECH_PUBLIC_NAME_LDH_CONTROL_HYPHEN"
    );
}
