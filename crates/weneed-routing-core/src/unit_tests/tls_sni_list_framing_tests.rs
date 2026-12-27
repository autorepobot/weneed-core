// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    SniffOutcome, SniffProtocol, SniffProtocolMask, parse_client_hello_sni, sniff_tcp_bytes,
};

fn append_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn plain_extension(ext_type: u16, ext_data: &[u8]) -> Vec<u8> {
    let data_len = u16::try_from(ext_data.len()).unwrap_or_default();
    let mut ext = Vec::new();
    append_u16(&mut ext, ext_type);
    append_u16(&mut ext, data_len);
    ext.extend_from_slice(ext_data);
    ext
}

fn server_name_entry(name_type: u8, name: &[u8]) -> Vec<u8> {
    let name_len = u16::try_from(name.len()).unwrap_or_default();
    let mut entry = vec![name_type];
    append_u16(&mut entry, name_len);
    entry.extend_from_slice(name);
    entry
}

fn wrap_sni_list(list_body: &[u8]) -> Vec<u8> {
    let list_len = u16::try_from(list_body.len()).unwrap_or_default();
    let mut ext_data = Vec::new();
    append_u16(&mut ext_data, list_len);
    ext_data.extend_from_slice(list_body);
    ext_data
}

fn hello_body_with_sni_data(sni_ext_data: &[u8]) -> Vec<u8> {
    let sni_ext = plain_extension(0, sni_ext_data);
    hello_body_with_extensions(&sni_ext)
}

fn hello_body_with_extensions(extensions: &[u8]) -> Vec<u8> {
    let ext_total = u16::try_from(extensions.len()).unwrap_or_default();
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x11; 32]);
    body.push(0);
    append_u16(&mut body, 2);
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(1);
    body.push(0);
    append_u16(&mut body, ext_total);
    body.extend_from_slice(extensions);
    body
}

fn tls_client_hello_record(body: &[u8]) -> Vec<u8> {
    let record_payload_len = u16::try_from(body.len() + 4).unwrap_or_default();
    let body_len_u32 = u32::try_from(body.len()).unwrap_or_default();
    let hs_len_bytes = body_len_u32.to_be_bytes();
    let mut record = vec![0x16, 0x03, 0x01];
    append_u16(&mut record, record_payload_len);
    record.push(0x01);
    record.extend_from_slice(&hs_len_bytes[1..4]);
    record.extend_from_slice(body);
    record
}

#[test]
fn malformed_sni_lists_are_rejected_instead_of_extracted() {
    let mut dup_host_entries = server_name_entry(0x00, b"first.example");
    dup_host_entries.extend_from_slice(&server_name_entry(0x00, b"second.example"));
    let dup_host_body = hello_body_with_sni_data(&wrap_sni_list(&dup_host_entries));
    assert!(
        parse_client_hello_sni(&dup_host_body).is_none(),
        "TLS ClientHello SNI list must reject duplicate names and malformed lengths"
    );

    let mut dup_type_entries = server_name_entry(0x07, &[0x01]);
    dup_type_entries.extend_from_slice(&server_name_entry(0x07, &[0x02]));
    dup_type_entries.extend_from_slice(&server_name_entry(0x00, b"ok.example"));
    let dup_type_body = hello_body_with_sni_data(&wrap_sni_list(&dup_type_entries));
    assert!(
        parse_client_hello_sni(&dup_type_body).is_none(),
        "TLS ClientHello SNI list must reject duplicate names and malformed lengths"
    );

    let empty_list_body = hello_body_with_sni_data(&wrap_sni_list(&[]));
    assert!(
        parse_client_hello_sni(&empty_list_body).is_none(),
        "TLS ClientHello SNI list must reject duplicate names and malformed lengths"
    );

    let empty_host_entries = server_name_entry(0x00, &[]);
    let empty_host_body = hello_body_with_sni_data(&wrap_sni_list(&empty_host_entries));
    assert!(
        parse_client_hello_sni(&empty_host_body).is_none(),
        "TLS ClientHello SNI list must reject duplicate names and malformed lengths"
    );

    let mut stray_tail_list = server_name_entry(0x00, b"ok.example");
    stray_tail_list.extend_from_slice(&[0xff, 0xee]);
    let stray_tail_list_body = hello_body_with_sni_data(&wrap_sni_list(&stray_tail_list));
    assert!(
        parse_client_hello_sni(&stray_tail_list_body).is_none(),
        "TLS ClientHello SNI list must reject duplicate names and malformed lengths"
    );

    let valid_entries = server_name_entry(0x00, b"ok.example");
    let mut extra_ext_tail = wrap_sni_list(&valid_entries);
    extra_ext_tail.extend_from_slice(&[0x00, 0x00]);
    let extra_ext_tail_body = hello_body_with_sni_data(&extra_ext_tail);
    assert!(
        parse_client_hello_sni(&extra_ext_tail_body).is_none(),
        "TLS ClientHello SNI list must reject duplicate names and malformed lengths"
    );

    let tls_only_mask = SniffProtocolMask::from_slice(&[SniffProtocol::Tls]);
    let dup_host_record = tls_client_hello_record(&dup_host_body);
    assert!(
        matches!(
            sniff_tcp_bytes(&dup_host_record, tls_only_mask, false),
            SniffOutcome::NotMatched
        ),
        "TLS ClientHello SNI list must reject duplicate names and malformed lengths"
    );
}

#[test]
fn valid_sni_and_absent_sni_client_hellos_keep_domain_extraction() {
    let canonical_sni_hello =
        hello_body_with_sni_data(&wrap_sni_list(&server_name_entry(0x00, b"Example.COM")));
    assert!(
        matches!(
            parse_client_hello_sni(&canonical_sni_hello),
            Some(Some(ref domain)) if domain.as_ref() == "example.com"
        ),
        "single host_name entry must extract its lowercase domain"
    );

    let dotted_sni_hello =
        hello_body_with_sni_data(&wrap_sni_list(&server_name_entry(0x00, b"Example.COM.")));
    assert!(
        matches!(
            parse_client_hello_sni(&dotted_sni_hello),
            Some(Some(ref domain)) if domain.as_ref() == "example.com"
        ),
        "host_name with a trailing root dot keeps existing domain normalization"
    );

    let mut nonhost_then_host = server_name_entry(0x01, &[0xab]);
    nonhost_then_host.extend_from_slice(&server_name_entry(0x00, b"nonfirst.example"));
    let prefixed_type_hello = hello_body_with_sni_data(&wrap_sni_list(&nonhost_then_host));
    assert!(
        matches!(
            parse_client_hello_sni(&prefixed_type_hello),
            Some(Some(ref domain)) if domain.as_ref() == "nonfirst.example"
        ),
        "unknown name_type before host_name must still yield the host_name domain"
    );

    let bare_unknown_list = server_name_entry(0x01, &[0xab, 0xcd]);
    let bare_unknown_hello = hello_body_with_sni_data(&wrap_sni_list(&bare_unknown_list));
    assert!(
        matches!(parse_client_hello_sni(&bare_unknown_hello), Some(None)),
        "SNI list with only non-host_name types stays a valid ClientHello without domain"
    );

    let versions_extension = plain_extension(0x002b, &[0x02, 0x03, 0x04]);
    let plain_client_hello = hello_body_with_extensions(&versions_extension);
    assert!(
        matches!(parse_client_hello_sni(&plain_client_hello), Some(None)),
        "ClientHello without server_name extension must return Some(None)"
    );

    let tls_only_mask = SniffProtocolMask::from_slice(&[SniffProtocol::Tls]);
    let valid_record = tls_client_hello_record(&canonical_sni_hello);
    assert!(
        matches!(
            sniff_tcp_bytes(&valid_record, tls_only_mask, false),
            SniffOutcome::Matched(ref res)
                if res.protocol == SniffProtocol::Tls
                    && res.domain.as_deref() == Some("example.com")
        ),
        "TCP TLS sniffer must extract SNI domain from a valid ClientHello record"
    );
    assert!(
        matches!(
            sniff_tcp_bytes(&valid_record, SniffProtocolMask::EMPTY, false),
            SniffOutcome::NotMatched
        ),
        "empty protocol mask disables TCP TLS sniffing"
    );
}
