// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

fn pad_bytes(buf: &mut Vec<u8>, align: usize) {
    while !buf.len().is_multiple_of(align) {
        buf.push(0_u8);
    }
}

fn append_u32(buf: &mut Vec<u8>, endian: Endian, value: u32) {
    let bytes = match endian {
        Endian::Little => value.to_le_bytes(),
        Endian::Big => value.to_be_bytes(),
    };
    buf.extend_from_slice(&bytes);
}

fn append_string_value(buf: &mut Vec<u8>, endian: Endian, text: &str) {
    if let Ok(len_u32) = u32::try_from(text.len()) {
        append_u32(buf, endian, len_u32);
    }
    buf.extend_from_slice(text.as_bytes());
    buf.push(0_u8);
}

fn append_signature_value(buf: &mut Vec<u8>, text: &str) {
    if let Ok(len_u8) = u8::try_from(text.len()) {
        buf.push(len_u8);
    }
    buf.extend_from_slice(text.as_bytes());
    buf.push(0_u8);
}

fn string_val(endian: Endian, text: &str) -> Vec<u8> {
    let mut result = Vec::new();
    append_string_value(&mut result, endian, text);
    result
}

fn uint32_val(endian: Endian, value: u32) -> Vec<u8> {
    let mut result = Vec::new();
    append_u32(&mut result, endian, value);
    result
}

fn sig_val(text: &str) -> Vec<u8> {
    let mut result = Vec::new();
    append_signature_value(&mut result, text);
    result
}

fn push_field(fields: &mut Vec<u8>, code: u8, sig: &str, value: &[u8]) {
    pad_bytes(fields, 8);
    fields.push(code);
    append_signature_value(fields, sig);
    let alignment = match sig {
        "y" | "g" => 1_usize,
        "n" | "q" => 2_usize,
        "s" | "o" | "i" | "u" | "b" | "h" => 4_usize,
        _ => 8_usize,
    };
    pad_bytes(fields, alignment);
    fields.extend_from_slice(value);
}

fn make_parts(
    endian: Endian,
    msg_type: u8,
    serial: u32,
    fields: &[u8],
    body: &[u8],
) -> ([u8; 16], Vec<u8>) {
    let padded_fields_len = fields.len().div_ceil(8_usize) * 8_usize;
    let mut tail = fields.to_vec();
    while tail.len() < padded_fields_len {
        tail.push(0_u8);
    }
    tail.extend_from_slice(body);
    let Ok(body_len_u32) = u32::try_from(body.len()) else {
        return ([0_u8; 16], Vec::new());
    };
    let Ok(fields_len_u32) = u32::try_from(fields.len()) else {
        return ([0_u8; 16], Vec::new());
    };
    let body_arr = match endian {
        Endian::Little => body_len_u32.to_le_bytes(),
        Endian::Big => body_len_u32.to_be_bytes(),
    };
    let serial_arr = match endian {
        Endian::Little => serial.to_le_bytes(),
        Endian::Big => serial.to_be_bytes(),
    };
    let fields_arr = match endian {
        Endian::Little => fields_len_u32.to_le_bytes(),
        Endian::Big => fields_len_u32.to_be_bytes(),
    };
    let endian_byte = match endian {
        Endian::Little => 0x6c_u8,
        Endian::Big => 0x42_u8,
    };
    let header = [
        endian_byte,
        msg_type,
        0_u8,
        1_u8,
        body_arr[0],
        body_arr[1],
        body_arr[2],
        body_arr[3],
        serial_arr[0],
        serial_arr[1],
        serial_arr[2],
        serial_arr[3],
        fields_arr[0],
        fields_arr[1],
        fields_arr[2],
        fields_arr[3],
    ];
    (header, tail)
}

fn decode_parts_msg(
    endian: Endian,
    msg_type: u8,
    serial: u32,
    fields: &[u8],
    body: &[u8],
) -> io::Result<DbusMessage> {
    let (fixed_header, tail_bytes) = make_parts(endian, msg_type, serial, fields, body);
    DbusMessage::decode_from_parts(fixed_header, &tail_bytes)
}

fn single_field_rejected(msg_type: u8, code: u8, sig: &str, value: &[u8]) -> bool {
    let mut raw_fields = Vec::new();
    push_field(&mut raw_fields, code, sig, value);
    decode_parts_msg(Endian::Little, msg_type, 11_u32, &raw_fields, &[]).is_err()
}

fn decode_rejects_fields(msg_type: u8, fields: &[u8]) -> bool {
    decode_parts_msg(Endian::Little, msg_type, 9_u32, fields, &[]).is_err()
}

fn replace_header_byte(source: [u8; 16], position: usize, byte_val: u8) -> [u8; 16] {
    let mut output = source;
    output[position] = byte_val;
    output
}

#[test]
fn mismatched_known_header_field_types_rejected() {
    let mut valid_buf = Vec::new();
    let path_val = string_val(Endian::Little, "/org/freedesktop/resolve1");
    push_field(&mut valid_buf, HDR_PATH, "o", &path_val);
    let serial_ok_val = uint32_val(Endian::Little, 77_u32);
    push_field(&mut valid_buf, HDR_REPLY_SERIAL, "u", &serial_ok_val);
    let (header_ok, tail_ok) = make_parts(Endian::Little, 2_u8, 11_u32, &valid_buf, &[]);
    let res_ok = DbusMessage::decode_from_parts(header_ok, &tail_ok);
    assert!(
        res_ok.is_ok(),
        "well-typed reply serial and path must decode"
    );
    let Ok(decoded_ok) = res_ok else {
        return;
    };
    assert_eq!(
        decoded_ok.fields.reply_serial,
        Some(77_u32),
        "valid reply serial decoded"
    );
    assert_eq!(
        decoded_ok.fields.path.as_deref(),
        Some("/org/freedesktop/resolve1"),
        "valid path decoded"
    );

    let reply_str_val = string_val(Endian::Little, "77");
    let iface_num_val = uint32_val(Endian::Little, 5_u32);
    let one_val = uint32_val(Endian::Little, 1_u32);
    let fds_str_val = string_val(Endian::Little, "0");
    let all_bad_rejected = single_field_rejected(2_u8, HDR_REPLY_SERIAL, "s", &reply_str_val)
        && single_field_rejected(1_u8, HDR_PATH, "s", &path_val)
        && single_field_rejected(1_u8, HDR_INTERFACE, "u", &iface_num_val)
        && single_field_rejected(1_u8, 0_u8, "u", &one_val)
        && single_field_rejected(2_u8, 9_u8, "s", &fds_str_val);
    assert!(
        all_bad_rejected,
        "known D-Bus header fields with mismatched variant types must be rejected"
    );
}

#[test]
fn valid_header_fields_and_extension_controls_hold() {
    let mut call_fields = Vec::new();
    push_field(
        &mut call_fields,
        HDR_PATH,
        "o",
        &string_val(Endian::Little, "/org/freedesktop/resolve1"),
    );
    push_field(
        &mut call_fields,
        HDR_INTERFACE,
        "s",
        &string_val(Endian::Little, "org.freedesktop.resolve1.Manager"),
    );
    push_field(
        &mut call_fields,
        HDR_MEMBER,
        "s",
        &string_val(Endian::Little, "SetLinkDNS"),
    );
    push_field(
        &mut call_fields,
        HDR_DESTINATION,
        "s",
        &string_val(Endian::Little, "org.freedesktop.resolve1"),
    );
    push_field(
        &mut call_fields,
        HDR_SENDER,
        "s",
        &string_val(Endian::Little, ":1.42"),
    );
    push_field(&mut call_fields, HDR_SIGNATURE, "g", &sig_val("is"));
    let mut call_body = Vec::new();
    call_body.extend_from_slice(&7_i32.to_le_bytes());
    let (clean_header, clean_tail) =
        make_parts(Endian::Little, 1_u8, 42_u32, &call_fields, &call_body);
    let call_res = DbusMessage::decode_from_parts(clean_header, &clean_tail);
    assert!(call_res.is_ok(), "clean little endian message decodes");
    let Ok(parsed_call) = call_res else {
        return;
    };
    assert_eq!(parsed_call.serial, 42_u32, "serial matches");
    assert_eq!(parsed_call.msg_type, 1_u8, "message type matches");
    assert_eq!(
        parsed_call.fields.path.as_deref(),
        Some("/org/freedesktop/resolve1"),
        "path matches"
    );
    assert_eq!(
        parsed_call.fields.member.as_deref(),
        Some("SetLinkDNS"),
        "member matches"
    );
    assert_eq!(
        parsed_call.fields.interface.as_deref(),
        Some("org.freedesktop.resolve1.Manager"),
        "interface matches"
    );
    assert_eq!(
        parsed_call.fields.signature.as_deref(),
        Some("is"),
        "signature matches"
    );
    assert_eq!(parsed_call.body, call_body, "body bytes match");

    let mut error_fields = Vec::new();
    push_field(
        &mut error_fields,
        HDR_ERROR_NAME,
        "s",
        &string_val(Endian::Big, "org.freedesktop.DBus.Error.Failed"),
    );
    push_field(
        &mut error_fields,
        HDR_REPLY_SERIAL,
        "u",
        &uint32_val(Endian::Big, 99_u32),
    );
    let be_body = string_val(Endian::Big, "failed");
    let error_res = decode_parts_msg(Endian::Big, 3_u8, 100_u32, &error_fields, &be_body);
    assert!(error_res.is_ok(), "clean big endian message decodes");
    let Ok(decoded_error) = error_res else {
        return;
    };
    assert_eq!(decoded_error.endian, Endian::Big, "endian matches");
    assert_eq!(
        decoded_error.fields.reply_serial,
        Some(99_u32),
        "big endian reply serial matches"
    );
    assert_eq!(decoded_error.body, be_body, "big endian body matches");

    let mut ext_fields = Vec::new();
    push_field(
        &mut ext_fields,
        HDR_MEMBER,
        "s",
        &string_val(Endian::Little, "SetLinkDNS"),
    );
    push_field(
        &mut ext_fields,
        42_u8,
        "u",
        &uint32_val(Endian::Little, 123_u32),
    );
    push_field(
        &mut ext_fields,
        9_u8,
        "u",
        &uint32_val(Endian::Little, 0_u32),
    );
    push_field(
        &mut ext_fields,
        200_u8,
        "s",
        &string_val(Endian::Little, "future"),
    );
    let ext_res = decode_parts_msg(Endian::Little, 1_u8, 7_u32, &ext_fields, &[]);
    assert!(
        ext_res.is_ok(),
        "unknown and unix fd header fields ignored cleanly"
    );
    let Ok(ext_decoded) = ext_res else {
        return;
    };
    assert_eq!(
        ext_decoded.fields.member.as_deref(),
        Some("SetLinkDNS"),
        "known member kept"
    );

    assert!(
        DbusMessage::decode_from_parts(replace_header_byte(clean_header, 0, 0x78_u8), &clean_tail)
            .is_err(),
        "bad endian marker rejected on baseline too"
    );
    assert!(
        DbusMessage::decode_from_parts(replace_header_byte(clean_header, 3, 2_u8), &clean_tail)
            .is_err(),
        "bad protocol version rejected on baseline too"
    );

    let mut long_tail = clean_tail.clone();
    long_tail.push(0_u8);
    assert!(
        DbusMessage::decode_from_parts(clean_header, &long_tail).is_err(),
        "extra tail byte rejected on baseline too"
    );
    let cut = clean_tail.len().saturating_sub(1_usize);
    if let Some(short_slice) = clean_tail.get(..cut) {
        assert!(
            DbusMessage::decode_from_parts(clean_header, short_slice).is_err(),
            "short tail rejected on baseline too"
        );
    }

    let mut payload = uint32_val(Endian::Little, 3_u32);
    payload.extend_from_slice(b"abc");
    payload.push(1_u8);
    let mut scratch = Vec::new();
    push_field(&mut scratch, HDR_MEMBER, "s", &payload);
    assert!(
        decode_rejects_fields(1_u8, &scratch),
        "nonzero string terminator rejected on baseline too"
    );

    payload = uint32_val(Endian::Little, 2_u32);
    payload.extend_from_slice(&[0xff_u8, 0xfe_u8]);
    payload.push(0_u8);
    scratch.clear();
    push_field(&mut scratch, HDR_INTERFACE, "s", &payload);
    assert!(
        decode_rejects_fields(1_u8, &scratch),
        "invalid utf8 string rejected on baseline too"
    );

    scratch.clear();
    push_field(&mut scratch, HDR_REPLY_SERIAL, "u", &[1_u8, 2_u8]);
    assert!(
        decode_rejects_fields(2_u8, &scratch),
        "truncated reply serial rejected on baseline too"
    );

    scratch.clear();
    push_field(&mut scratch, 77_u8, "d", &[0_u8; 8]);
    assert!(
        decode_rejects_fields(1_u8, &scratch),
        "unsupported unknown variant signature rejected on baseline too"
    );

    scratch.clear();
    push_field(&mut scratch, 78_u8, "u", &[1_u8]);
    assert!(
        decode_rejects_fields(1_u8, &scratch),
        "truncated unknown field value rejected on baseline too"
    );
}
