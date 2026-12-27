// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

fn wrap_ext_frame(label: &[u8], raw_exts: &[u8]) -> Vec<u8> {
    let Ok(name_len) = u8::try_from(label.len()) else {
        return Vec::new();
    };
    let Ok(ext_len) = u16::try_from(raw_exts.len()) else {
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
    body.extend_from_slice(label);
    body.extend_from_slice(&ext_len.to_be_bytes());
    body.extend_from_slice(raw_exts);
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
fn truncated_extension_records_fail_closed() {
    let repeated = wrap_ext_frame(b"outer.example", &[0, 1, 0, 0, 0, 1, 0, 0]);
    assert!(parse_ech_config_list_public_names(&repeated).is_err());
    let tiny_slice = wrap_ext_frame(b"outer-ext.example", &[0x00, 0x1a]);
    let data_overflow_frame = wrap_ext_frame(b"outer-ext.example", &[0x00, 0x1a, 0x00, 0x05, 0xaa]);
    let orphan_tail_frame =
        wrap_ext_frame(b"outer-ext.example", &[0x00, 0x1a, 0x00, 0x00, 0x00, 0x1b]);
    let all_rejected = parse_ech_config_list_public_names(&tiny_slice).is_err()
        && parse_ech_config_list_public_names(&data_overflow_frame).is_err()
        && parse_ech_config_list_public_names(&orphan_tail_frame).is_err();
    assert!(all_rejected, "ECH_EXT_TLV_FRAMING_SHARED_MARKER");
}

#[test]
fn well_formed_grease_extensions_still_load() {
    let mut well_exts = Vec::new();
    well_exts.extend_from_slice(&0x1a1au16.to_be_bytes());
    well_exts.extend_from_slice(&2u16.to_be_bytes());
    well_exts.extend_from_slice(b"ab");
    well_exts.extend_from_slice(&0x2a2au16.to_be_bytes());
    well_exts.extend_from_slice(&0u16.to_be_bytes());
    let good_frame = wrap_ext_frame(b"Outer-Ext.Example", &well_exts);
    let empty_ext_frame = wrap_ext_frame(b"outer-ext.example", &[]);
    assert!(
        parse_ech_config_list_public_names(&good_frame).is_ok_and(|items| items.len() == 1
            && items
                .first()
                .is_some_and(|item| item.as_ref() == "outer-ext.example")),
        "ECH_EXT_TLV_FRAMING_CONTROL_VALID"
    );
    assert!(
        parse_ech_config_list_public_names(&empty_ext_frame).is_ok(),
        "ECH_EXT_TLV_FRAMING_CONTROL_EMPTY"
    );
}
