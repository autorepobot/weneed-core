// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

fn push_varint(out: &mut Vec<u8>, value: u64) {
    if value < 64 {
        out.push(u8::try_from(value).unwrap_or(0));
    } else if value < 16_384 {
        let encoded = u16::try_from(value | 0x4000).unwrap_or(0);
        out.extend_from_slice(&encoded.to_be_bytes());
    } else {
        let encoded = u32::try_from(value | 0x8000_0000).unwrap_or(0);
        out.extend_from_slice(&encoded.to_be_bytes());
    }
}

fn crypto_frame(offset: usize, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 8);
    push_varint(&mut out, 0x06);
    push_varint(&mut out, u64::try_from(offset).unwrap_or(u64::MAX));
    push_varint(&mut out, u64::try_from(data.len()).unwrap_or(u64::MAX));
    out.extend_from_slice(data);
    out
}

fn sample_handshake() -> Vec<u8> {
    let sni = b"pq-retrans.example";
    let list_body_len = sni.len() + 3;
    let ext_data_len = list_body_len + 2;
    let mut exts = Vec::new();
    exts.extend_from_slice(&0x0000_u16.to_be_bytes());
    exts.extend_from_slice(&u16::try_from(ext_data_len).unwrap_or(0).to_be_bytes());
    exts.extend_from_slice(&u16::try_from(list_body_len).unwrap_or(0).to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&u16::try_from(sni.len()).unwrap_or(0).to_be_bytes());
    exts.extend_from_slice(sni);
    exts.extend_from_slice(&0x0015_u16.to_be_bytes());
    exts.extend_from_slice(&128_u16.to_be_bytes());
    exts.extend_from_slice(&[0_u8; 128]);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x11_u8; 32]);
    body.push(0);
    body.extend_from_slice(&2_u16.to_be_bytes());
    body.extend_from_slice(&0x1301_u16.to_be_bytes());
    body.push(1);
    body.push(0);
    body.extend_from_slice(&u16::try_from(exts.len()).unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&exts);

    let body_len = u32::try_from(body.len()).unwrap_or(0).to_be_bytes();
    let mut hs = vec![0x01, body_len[1], body_len[2], body_len[3]];
    hs.extend_from_slice(&body);
    hs
}

fn matched_expected_domain(outcome: &SniffOutcome) -> bool {
    matches!(
        outcome,
        SniffOutcome::Matched(res)
            if res.protocol == SniffProtocol::Quic
                && res.domain.as_deref() == Some("pq-retrans.example")
    )
}

#[test]
fn reordered_crypto_retransmissions_share_the_capture_budget() {
    let body = vec![0x5a; MAX_QUIC_CRYPTO_BYTES];
    let mut capture = QuicCryptoAssembler::default();
    for start in [4096, 2048, 1024, 512, 256] {
        assert!(capture.insert(start, &body[start..]));
    }
    let retained = capture.storage.payload_capacity();
    assert!(retained <= MAX_QUIC_CRYPTO_BYTES, "retained {retained} bytes");
    assert!(capture.insert(0, &body[..256]));
    assert_eq!(capture.storage.prefix(), body);
}

#[test]
fn handshake_size_includes_the_header_in_the_capture_limit() {
    let mut exact = QuicCryptoAssembler::default();
    assert!(exact.insert(0, &[1, 0, 0x3f, 0xfc]));
    assert!(matches!(exact.try_parse_client_hello(), SniffOutcome::NeedMoreData));
    let mut too_large = QuicCryptoAssembler::default();
    assert!(too_large.insert(0, &[1, 0, 0x3f, 0xfd]));
    assert!(matches!(too_large.try_parse_client_hello(), SniffOutcome::NotMatched));
}

#[test]
fn same_offset_extended_crypto_retransmission_reassembles_sni() {
    let hs = sample_handshake();
    let mut assembler = QuicCryptoAssembler::default();

    let first_piece = crypto_frame(0, &hs[0..48]);
    assert!(parse_quic_crypto_frames(&first_piece, &mut assembler));

    let early_tail_piece = crypto_frame(64, &hs[64..88]);
    assert!(parse_quic_crypto_frames(&early_tail_piece, &mut assembler));
    assert!(matches!(
        assembler.try_parse_client_hello(),
        SniffOutcome::NeedMoreData
    ));

    let extended_retransmission = crypto_frame(64, &hs[64..]);
    assert!(parse_quic_crypto_frames(
        &extended_retransmission,
        &mut assembler
    ));

    let bridge_piece = crypto_frame(48, &hs[48..64]);
    assert!(parse_quic_crypto_frames(&bridge_piece, &mut assembler));

    let outcome = assembler.try_parse_client_hello();
    assert!(
        matched_expected_domain(&outcome),
        "retransmitted longer crypto chunk must complete queued sni"
    );
}

#[test]
fn disjoint_subset_and_invalid_crypto_cases_stay_consistent() {
    let hs = sample_handshake();

    let mut disjoint = QuicCryptoAssembler::default();
    let tail_first = crypto_frame(60, &hs[60..]);
    assert!(parse_quic_crypto_frames(&tail_first, &mut disjoint));
    assert!(matches!(
        disjoint.try_parse_client_hello(),
        SniffOutcome::NeedMoreData
    ));
    let head_second = crypto_frame(0, &hs[..60]);
    assert!(parse_quic_crypto_frames(&head_second, &mut disjoint));
    assert!(matched_expected_domain(&disjoint.try_parse_client_hello()));

    let mut subset_after_longer = QuicCryptoAssembler::default();
    assert!(subset_after_longer.insert(60, &hs[60..]));
    assert!(subset_after_longer.insert(60, &hs[60..80]));
    assert!(subset_after_longer.insert(0, &hs[..60]));
    assert!(matched_expected_domain(
        &subset_after_longer.try_parse_client_hello()
    ));

    let mut limits = QuicCryptoAssembler::default();
    assert!(!limits.insert(usize::MAX, &[1_u8, 2_u8]));
    assert!(!limits.insert(MAX_QUIC_CRYPTO_BYTES, &[9_u8]));
    assert!(limits.insert(MAX_QUIC_CRYPTO_BYTES - 4, &[1_u8, 2_u8, 3_u8, 4_u8]));

    let mut non_hello = QuicCryptoAssembler::default();
    assert!(non_hello.insert(0, &[0x02_u8, 0x00, 0x00, 0x28, 0x03, 0x03]));
    assert!(matches!(
        non_hello.try_parse_client_hello(),
        SniffOutcome::NotMatched
    ));

    let mut partial = QuicCryptoAssembler::default();
    assert!(partial.insert(0, &[0x01_u8]));
    assert!(matches!(
        partial.try_parse_client_hello(),
        SniffOutcome::NeedMoreData
    ));
}
