// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

fn long_name_text() -> String {
    let mut text = String::with_capacity(253);
    for index in 0..127 {
        if index != 0 {
            text.push('.');
        }
        text.push('a');
    }
    text
}

fn max_owner_wire() -> Vec<u8> {
    let mut wire = Vec::with_capacity(255);
    for _ in 0..127 {
        wire.push(1);
        wire.push(b'a');
    }
    wire.push(0);
    wire
}

fn plain_query(name: &str, qtype: u16) -> Vec<u8> {
    let mut packet = vec![0x11, 0x22, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    if write_name(&mut packet, name).is_none() {
        return Vec::new();
    }
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&1_u16.to_be_bytes());
    packet
}

fn status_message_packet() -> Vec<u8> {
    let mut packet = vec![0x42, 0x24, 0x10, 0x00, 0, 1, 0, 1, 0, 0, 0, 1];
    packet.extend_from_slice(&[6, b's', b't', b'a', b't', b'u', b's']);
    packet.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0]);
    packet.extend_from_slice(&1_u16.to_be_bytes());
    packet.extend_from_slice(&1_u16.to_be_bytes());
    let inner_owner = packet.len();
    packet.extend_from_slice(&max_owner_wire());
    packet.extend_from_slice(&1_u16.to_be_bytes());
    packet.extend_from_slice(&1_u16.to_be_bytes());
    packet.extend_from_slice(&60_u32.to_be_bytes());
    packet.extend_from_slice(&4_u16.to_be_bytes());
    packet.extend_from_slice(&[192, 0, 2, 1]);
    let pointer_word = u16::try_from(inner_owner).map_or(0xc000_u16, |value| 0xc000_u16 | value);
    packet.extend_from_slice(&pointer_word.to_be_bytes());
    packet.extend_from_slice(&1_u16.to_be_bytes());
    packet.extend_from_slice(&1_u16.to_be_bytes());
    packet.extend_from_slice(&60_u32.to_be_bytes());
    packet.extend_from_slice(&4_u16.to_be_bytes());
    packet.extend_from_slice(&[192, 0, 2, 2]);
    packet
}

#[test]
fn inspect_accepts_compressed_owner_after_max_label_owner() {
    let packet = status_message_packet();
    let question_failed = Question::parse(&packet).is_err();
    let inspected = inspect_message(&packet);
    let unsupported = unsupported_message(&packet);
    assert!(
        question_failed
            && matches!(inspected, Ok((true, false)))
            && matches!(unsupported, Ok(true)),
        "valid compressed max-label owner must be recognized as unsupported shape"
    );
}

#[test]
fn inspect_and_parse_accept_standard_names_and_opt() {
    let simple = plain_query("one.test", 1);
    assert!(
        Question::parse(&simple).is_ok() && matches!(inspect_message(&simple), Ok((false, false))),
        "ordinary question must parse and inspect cleanly"
    );

    let mut keepalive_query = simple.clone();
    keepalive_query[10..12].copy_from_slice(&1_u16.to_be_bytes());
    keepalive_query.extend_from_slice(&[
        0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x0b, 0x00, 0x00,
    ]);
    assert!(
        Question::parse(&keepalive_query).is_ok()
            && matches!(inspect_message(&keepalive_query), Ok((false, true))),
        "OPT keepalive query must keep keepalive flag"
    );

    let long_query = plain_query(&long_name_text(), 1);
    assert!(
        Question::parse(&long_query).is_ok()
            && matches!(unsupported_message(&long_query), Ok(false)),
        "uncompressed max-label question must stay accepted"
    );
}
