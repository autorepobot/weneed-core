// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(feature = "crypto")]

use weneed_nowhere_wire::{
    AES128_CTR_TCP_MAX_BYTES, CHACHA20_TCP_MAX_BYTES, MORPH_TCP_CORE_PASSTHROUGH_MAX_LEN,
    MORPH_UDP_CORE_FULL_MASK_MAX_LEN, MORPH_UDP_NONCE_LEN, MorphCipher, MorphCipherError,
    MorphDatagramCipher, MorphGrade, MorphKeys, MorphStreamCipher, MorphTcpCodec, MorphUdpCodec,
    MorphUdpError, QUIC_VERSION_1, SharedKey, is_supported_quic_ingress_packet,
};

fn test_keys() -> MorphKeys {
    let shared = SharedKey::parse("0123456789abcdef0123456789abcdef").expect("valid key");
    MorphKeys::derive(&shared)
}

fn make_tls_record(content_type: u8, version: u16, body: &[u8]) -> Vec<u8> {
    let len = u16::try_from(body.len()).expect("record body fits u16");
    let mut out = Vec::with_capacity(5 + body.len());
    out.push(content_type);
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    out
}

#[test]
fn chacha20_rfc8439_vector_cross_block_offsets_and_exhaustion_limit() {
    // RFC 8439 Section 2.4.2 test vector, except NW3 starts at block counter = 0
    // (RFC 8439 2.4.2 starts at counter = 1, i.e., byte offset 64!).
    let mut key = [0u8; 32];
    for (idx, slot) in key.iter_mut().enumerate() {
        *slot = u8::try_from(idx).expect("fits u8");
    }
    let nonce = [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
    ];
    let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let expected_ciphertext_at_counter_1: [u8; 114] = [
        0x6e, 0x2e, 0x35, 0x9a, 0x25, 0x68, 0xf9, 0x80, 0x41, 0xba, 0x07, 0x28, 0xdd, 0x0d, 0x69,
        0x81, 0xe9, 0x7e, 0x7a, 0xec, 0x1d, 0x43, 0x60, 0xc2, 0x0a, 0x27, 0xaf, 0xcc, 0xfd, 0x9f,
        0xae, 0x0b, 0xf9, 0x1b, 0x65, 0xc5, 0x52, 0x47, 0x33, 0xab, 0x8f, 0x59, 0x3d, 0xab, 0xcd,
        0x62, 0xb3, 0x57, 0x16, 0x39, 0xd6, 0x24, 0xe6, 0x51, 0x52, 0xab, 0x8f, 0x53, 0x0c, 0x35,
        0x9f, 0x08, 0x61, 0xd8, 0x07, 0xca, 0x0d, 0xbf, 0x50, 0x0d, 0x6a, 0x61, 0x56, 0xa3, 0x8e,
        0x08, 0x8a, 0x22, 0xb6, 0x5e, 0x52, 0xbc, 0x51, 0x4d, 0x16, 0xcc, 0xf8, 0x06, 0x81, 0x8c,
        0xe9, 0x1a, 0xb7, 0x79, 0x37, 0x36, 0x5a, 0xf9, 0x0b, 0xbf, 0x74, 0xa3, 0x5b, 0xe6, 0xb4,
        0x0b, 0x8e, 0xed, 0xf2, 0x78, 0x5e, 0x42, 0x87, 0x4d,
    ];

    let mut stream = MorphStreamCipher::new_tcp(MorphCipher::ChaCha20Ietf, &key, &nonce);
    let mut buf = *plaintext;
    // Seeking directly to byte offset 64 == RFC 8439 block counter 1!
    stream
        .apply_keystream(64, &mut buf)
        .expect("seek to block 1");
    assert_eq!(buf, expected_ciphertext_at_counter_1);

    // Cross-block arbitrary splits must match one-shot keystream application.
    let mut oneshot = vec![0x5au8; 300];
    let mut full_cipher = MorphStreamCipher::new_tcp(MorphCipher::ChaCha20Ietf, &key, &nonce);
    full_cipher.apply_next(&mut oneshot).expect("oneshot");

    let mut split_buf = vec![0x5au8; 300];
    let mut split_cipher = MorphStreamCipher::new_tcp(MorphCipher::ChaCha20Ietf, &key, &nonce);
    for &(start, end) in &[
        (0usize, 3),
        (3, 64),
        (64, 65),
        (65, 129),
        (200, 300),
        (129, 200),
    ] {
        split_cipher
            .apply_keystream(u64::try_from(start).expect("u64"), &mut split_buf[start..end])
            .expect("split apply");
    }
    assert_eq!(split_buf, oneshot);

    // Exact exhaustion limit: 2^38 - 64 = 274_877_906_880.
    let tail_start = CHACHA20_TCP_MAX_BYTES - 70;
    let mut tail_buf = [0x33u8; 70];
    split_cipher
        .apply_keystream(tail_start, &mut tail_buf)
        .expect("up to exact limit succeeds");
    assert_eq!(split_cipher.position(), CHACHA20_TCP_MAX_BYTES);

    let mut overrun = [0x99u8; 4];
    assert_eq!(
        split_cipher.apply_next(&mut overrun),
        Err(MorphCipherError::StreamExhausted)
    );
    assert_eq!(overrun, [0x99u8; 4], "overrun must not mutate buffer");
}

#[test]
fn aes128_ctr_cross_block_big_endian_counter_and_exhaustion_limit() {
    let keys = test_keys();
    let nonce = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    ];

    // TCP cross-block & random-offset consistency (spanning >16 blocks to exercise batching).
    let mut oneshot = vec![0xa7u8; 600];
    let mut c1 = MorphStreamCipher::new_tcp(MorphCipher::Aes128Ctr, keys.tcp_c2s(), &nonce);
    c1.apply_next(&mut oneshot).expect("aes tcp oneshot");

    let mut split = vec![0xa7u8; 600];
    let mut c2 = MorphStreamCipher::new_tcp(MorphCipher::Aes128Ctr, keys.tcp_c2s(), &nonce);
    for &(s, e) in &[(0usize, 1), (1, 17), (17, 300), (450, 600), (300, 450)] {
        c2.apply_keystream(u64::try_from(s).expect("u64"), &mut split[s..e])
            .expect("aes tcp split");
    }
    assert_eq!(split, oneshot);

    // TCP limit 2^48: last 33 bytes succeed, 1 byte past 2^48 fails without mutating buffer.
    let near_end = AES128_CTR_TCP_MAX_BYTES - 33;
    let mut tail = [0x11u8; 33];
    c2.apply_keystream(near_end, &mut tail)
        .expect("up to 2^48 succeeds");
    assert_ne!(tail, [0x11u8; 33]);
    let mut extra = [0x77u8; 2];
    assert_eq!(
        c2.apply_keystream(AES128_CTR_TCP_MAX_BYTES - 1, &mut extra),
        Err(MorphCipherError::StreamExhausted)
    );
    assert_eq!(extra, [0x77u8; 2]);

    // UDP counter big-endian carry across 32-bit block boundary and slice consistency.
    let udp_cipher = MorphDatagramCipher::new_udp(MorphCipher::Aes128Ctr, keys.udp_c2s());
    let mut u_full = vec![0x42u8; 333];
    udp_cipher
        .apply_keystream(&nonce, 0, &mut u_full)
        .expect("udp full");
    let mut u_parts = vec![0x42u8; 333];
    udp_cipher
        .apply_keystream(&nonce, 0, &mut u_parts[..25])
        .expect("udp head");
    udp_cipher
        .apply_keystream(&nonce, 25, &mut u_parts[25..290])
        .expect("udp mid");
    udp_cipher
        .apply_keystream(&nonce, 290, &mut u_parts[290..])
        .expect("udp tail");
    assert_eq!(u_parts, u_full);
}

#[test]
fn morph_tcp_core_18432_18433_boundaries_and_arbitrary_partial_splits() {
    let keys = test_keys();
    let nonce = [0x3c; 12];

    let body_18432: Vec<u8> = (0..MORPH_TCP_CORE_PASSTHROUGH_MAX_LEN)
        .map(|i| u8::try_from((i * 7 + 3) & 0xff).expect("u8"))
        .collect();
    let body_18433: Vec<u8> = (0..=MORPH_TCP_CORE_PASSTHROUGH_MAX_LEN)
        .map(|i| u8::try_from((i * 11 + 5) & 0xff).expect("u8"))
        .collect();

    let rec_pass = make_tls_record(23, 0x0303, &body_18432);
    let rec_over = make_tls_record(23, 0x0303, &body_18433);
    let rec_hs = make_tls_record(22, 0x0303, &[0xaa; 40]);
    let rec_legacy_tls10 = make_tls_record(23, 0x0301, &[0xbb; 40]);
    let rec_zero = make_tls_record(23, 0x0303, &[]);
    let rec_after_zero = make_tls_record(23, 0x0303, &[0xcc; 19]);

    let mut clear_stream = Vec::new();
    for part in [
        &rec_pass,
        &rec_over,
        &rec_hs,
        &rec_legacy_tls10,
        &rec_zero,
        &rec_after_zero,
    ] {
        clear_stream.extend_from_slice(part);
    }

    for cipher in [MorphCipher::Aes128Ctr, MorphCipher::ChaCha20Ietf] {
        let mut sender =
            MorphTcpCodec::new_sender(MorphGrade::Core, cipher, keys.tcp_c2s(), &nonce);
        let mut wire = clear_stream.clone();
        // Transform sender side across prime-sized partial boundaries (including split 5B headers!).
        let mut pos = 0usize;
        let send_steps = [1usize, 2, 3, 7, 511, 4099];
        let mut step_idx = 0usize;
        while pos < wire.len() {
            let take = send_steps[step_idx % send_steps.len()].min(wire.len() - pos);
            sender
                .transform_in_place(&mut wire[pos..pos + take])
                .expect("sender transform");
            pos += take;
            step_idx += 1;
        }
        assert_eq!(
            sender.offset(),
            u64::try_from(clear_stream.len()).expect("u64")
        );

        // Record 0 (type=23, ver=0x0303, len=18432): 5B header MUST be masked, body MUST be clear!
        assert_ne!(&wire[..5], &clear_stream[..5]);
        assert_eq!(
            &wire[5..5 + MORPH_TCP_CORE_PASSTHROUGH_MAX_LEN],
            &body_18432[..]
        );

        // Record 1 (type=23, ver=0x0303, len=18433): 5B header AND 18433B body MUST be masked!
        let r1_start = rec_pass.len();
        assert_ne!(&wire[r1_start..r1_start + 5], &clear_stream[r1_start..r1_start + 5]);
        assert_ne!(
            &wire[r1_start + 5..r1_start + 5 + body_18433.len()],
            &body_18433[..]
        );

        // Handshake (type=22) and legacy_version=0x0301 bodies MUST be masked!
        let r2_start = r1_start + rec_over.len();
        assert_ne!(&wire[r2_start + 5..r2_start + rec_hs.len()], &[0xaa; 40]);
        let r3_start = r2_start + rec_hs.len();
        assert_ne!(
            &wire[r3_start + 5..r3_start + rec_legacy_tls10.len()],
            &[0xbb; 40]
        );

        // Receiver side with different partial boundaries recovers exact clear stream.
        let mut receiver =
            MorphTcpCodec::new_receiver(MorphGrade::Core, cipher, keys.tcp_c2s(), &nonce);
        let mut recovered = wire;
        let mut rpos = 0usize;
        let recv_steps = [2usize, 1, 4, 13, 1021, 2053];
        let mut r_idx = 0usize;
        while rpos < recovered.len() {
            let take = recv_steps[r_idx % recv_steps.len()].min(recovered.len() - rpos);
            receiver
                .transform_in_place(&mut recovered[rpos..rpos + take])
                .expect("receiver transform");
            rpos += take;
            r_idx += 1;
        }
        assert_eq!(recovered, clear_stream);
    }
}

#[test]
fn morph_udp_core_41_42_boundaries_and_quic_version_filter() {
    let keys = test_keys();
    let nonce = [0x91; MORPH_UDP_NONCE_LEN];

    for cipher in [MorphCipher::Aes128Ctr, MorphCipher::ChaCha20Ietf] {
        let codec = MorphUdpCodec::new(MorphGrade::Core, cipher, keys.udp_c2s());
        let full_codec = MorphUdpCodec::new(MorphGrade::Full, cipher, keys.udp_c2s());

        // Wire packets <= 12 bytes (including 12B UDP Prelude) must be dropped.
        for short_len in [0usize, 1, 11, 12] {
            let mut pkt = vec![0x55u8; short_len];
            assert_eq!(
                codec.open_datagram_in_place(&mut pkt),
                Err(MorphUdpError::PacketTooShort)
            );
        }

        // Short header (bit 7 == 0) with L = 41 -> full payload masked.
        let mut short_41 = vec![0x43u8; MORPH_UDP_CORE_FULL_MASK_MAX_LEN];
        for (i, b) in short_41.iter_mut().enumerate().skip(1) {
            *b = u8::try_from((i * 19 + 1) & 0xff).expect("u8");
        }
        let mut wire_41 = Vec::new();
        codec
            .seal_datagram(&nonce, &short_41, &mut wire_41)
            .expect("seal 41");
        assert_eq!(wire_41.len(), 12 + 41);
        assert_ne!(wire_41[12 + 25], short_41[25], "L=41 byte 25 must be masked");
        let recovered_41 = codec.open_datagram_in_place(&mut wire_41).expect("open 41");
        assert_eq!(recovered_41, &short_41[..]);

        // Short header (bit 7 == 0) with L = 42 -> [0..25) & [26..42) masked, byte 25 unmasked!
        let mut short_42 = vec![0x43u8; 42];
        for (i, b) in short_42.iter_mut().enumerate().skip(1) {
            *b = u8::try_from((i * 23 + 7) & 0xff).expect("u8");
        }
        let mut wire_42 = Vec::new();
        codec
            .seal_datagram(&nonce, &short_42, &mut wire_42)
            .expect("seal 42");
        assert_eq!(
            wire_42[12 + 25],
            short_42[25],
            "Core short-header L=42 middle byte 25 must remain unmasked on wire"
        );
        assert_ne!(&wire_42[12..12 + 25], &short_42[..25]);
        assert_ne!(&wire_42[12 + 26..], &short_42[26..]);
        let recovered_42 = codec.open_datagram_in_place(&mut wire_42).expect("open 42");
        assert_eq!(recovered_42, &short_42[..]);

        // Full grade with short header L = 42 masks middle byte 25 as well.
        let mut full_wire_42 = Vec::new();
        full_codec
            .seal_datagram(&nonce, &short_42, &mut full_wire_42)
            .expect("full seal 42");
        let recovered_full_42 = full_codec
            .open_datagram_in_place(&mut full_wire_42)
            .expect("full open 42");
        assert_eq!(recovered_full_42, &short_42[..]);

        // Long header (bit 7 == 1) with L = 42 and L = 96 -> full payload masked in Core!
        let mut long_96 = vec![0xc3u8; 96];
        for (i, b) in long_96.iter_mut().enumerate().skip(1) {
            *b = u8::try_from((i * 29 + 11) & 0xff).expect("u8");
        }
        let mut wire_long = Vec::new();
        codec
            .seal_datagram(&nonce, &long_96, &mut wire_long)
            .expect("seal long 96");
        assert_ne!(
            &wire_long[12 + 25..12 + 80],
            &long_96[25..80],
            "Core long-header middle bytes must be masked"
        );
        let recovered_long = codec
            .open_datagram_in_place(&mut wire_long)
            .expect("open long 96");
        assert_eq!(recovered_long, &long_96[..]);
    }

    // QUIC ingress packet filter tests.
    let supported = [QUIC_VERSION_1];
    assert!(!is_supported_quic_ingress_packet(&[], &supported));
    assert!(is_supported_quic_ingress_packet(&[0x40], &supported));
    assert!(is_supported_quic_ingress_packet(&[0x5f, 0xaa], &supported));
    assert!(!is_supported_quic_ingress_packet(&[0xc0, 0x00, 0x00, 0x00], &supported));
    assert!(!is_supported_quic_ingress_packet(
        &[0xc0, 0x00, 0x00, 0x00, 0x00, 0x01],
        &[0, QUIC_VERSION_1]
    ));
    assert!(!is_supported_quic_ingress_packet(
        &[0xc0, 0xde, 0xad, 0xbe, 0xef, 0x00],
        &supported
    ));
    assert!(is_supported_quic_ingress_packet(
        &[0xc0, 0x00, 0x00, 0x00, 0x01, 0x08],
        &supported
    ));
}
