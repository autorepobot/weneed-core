// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(feature = "crypto")]

use std::sync::{Arc, Barrier};
use std::thread;

use weneed_nowhere_wire::{
    ClientHelloError, ClientHelloInspector, ClientHelloStatus, MORPH_MAX_COUNTER,
    MORPH_REPLAY_MAX_IDENTITIES, MorphKeys, MorphPreludeError, MorphPreludePolicy,
    MorphReplayError, MorphReplayRegistry, MorphSequence, SharedKey,
};
use weneed_nowhere_wire::morph::{
    encode_tcp_prelude_with_base, generate_tcp_client_header, generate_tcp_prelude,
    generate_udp_prelude, verify_and_decode_tcp_prelude,
};

fn test_morph_keys() -> MorphKeys {
    let shared = SharedKey::parse("0123456789abcdef0123456789abcdef").expect("valid key");
    MorphKeys::derive(&shared)
}

fn build_tls13_client_hello_records(extra_ext_len: usize, max_record_body: usize) -> Vec<u8> {
    let mut exts = Vec::new();
    // Extension 0x002b: supported_versions offering TLS 1.3 (0x0304) and TLS 1.2 (0x0303)
    exts.extend_from_slice(&0x002bu16.to_be_bytes());
    exts.extend_from_slice(&5u16.to_be_bytes());
    exts.push(4);
    exts.extend_from_slice(&0x0304u16.to_be_bytes());
    exts.extend_from_slice(&0x0303u16.to_be_bytes());

    if extra_ext_len > 0 {
        // Padding extension 0x0015
        exts.extend_from_slice(&0x0015u16.to_be_bytes());
        let pad_len = u16::try_from(extra_ext_len).expect("fits in u16");
        exts.extend_from_slice(&pad_len.to_be_bytes());
        exts.resize(exts.len() + extra_ext_len, 0);
    }

    let mut ch_body = Vec::new();
    ch_body.extend_from_slice(&0x0303u16.to_be_bytes()); // legacy_version
    ch_body.extend_from_slice(&[0x42u8; 32]); // random
    ch_body.push(32); // session_id_len
    ch_body.extend_from_slice(&[0x11u8; 32]); // session_id
    ch_body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites_len
    ch_body.extend_from_slice(&0x1301u16.to_be_bytes()); // TLS_AES_128_GCM_SHA256
    ch_body.push(1); // compression_methods_len
    ch_body.push(0x00); // null compression
    let ext_total = u16::try_from(exts.len()).expect("ext total fits u16");
    ch_body.extend_from_slice(&ext_total.to_be_bytes());
    ch_body.extend_from_slice(&exts);

    let mut handshake = Vec::with_capacity(4 + ch_body.len());
    handshake.push(1); // ClientHello
    let len_u32 = u32::try_from(ch_body.len()).expect("fits u24");
    let len_be = len_u32.to_be_bytes();
    handshake.extend_from_slice(&len_be[1..4]);
    handshake.extend_from_slice(&ch_body);

    let mut records = Vec::new();
    for chunk in handshake.chunks(max_record_body) {
        records.push(22); // Handshake
        records.extend_from_slice(&0x0301u16.to_be_bytes());
        let chunk_len = u16::try_from(chunk.len()).expect("fits record u16");
        records.extend_from_slice(&chunk_len.to_be_bytes());
        records.extend_from_slice(chunk);
    }
    records
}

#[test]
fn morph_keys_subkey_distinctness_and_redacted_debug() {
    let keys = test_morph_keys();
    let all = [
        keys.morph_root(),
        keys.tcp_c2s(),
        keys.tcp_s2c(),
        keys.udp_c2s(),
        keys.udp_s2c(),
        keys.tcp_prelude_auth(),
        keys.tcp_prelude_mask(),
    ];
    for i in 0..all.len() {
        for j in (i + 1)..all.len() {
            assert_ne!(all[i], all[j], "subkeys {i} and {j} must be distinct");
        }
    }
    assert!(format!("{keys:?}").contains("REDACTED"));
}

#[test]
fn morph_sequence_48_bit_exhaustion_without_wrap() {
    let seq = MorphSequence::with_identity_and_start(0x1122_3344_5566_7788, MORPH_MAX_COUNTER - 1)
        .expect("valid start");
    assert_eq!(
        seq.allocate(),
        Ok((0x1122_3344_5566_7788, MORPH_MAX_COUNTER - 1))
    );
    assert_eq!(
        seq.allocate(),
        Ok((0x1122_3344_5566_7788, MORPH_MAX_COUNTER))
    );
    assert_eq!(seq.allocate(), Err(MorphPreludeError::CounterExhausted));
    assert_eq!(seq.allocate(), Err(MorphPreludeError::CounterExhausted));
    assert_eq!(
        MorphSequence::with_identity_and_start(1, 0).unwrap_err(),
        MorphPreludeError::InvalidCounter
    );
    assert_eq!(
        MorphSequence::with_identity_and_start(1, MORPH_MAX_COUNTER + 1).unwrap_err(),
        MorphPreludeError::InvalidCounter
    );
}

#[test]
fn tcp_and_udp_preludes_distributions_bit7_preservation_and_tamper_rejection() {
    let keys = test_morph_keys();
    let nonce = [0xa5u8; 12];
    let identity = 0xfedc_ba98_7654_3210;

    for policy in [
        MorphPreludePolicy::Fade,
        MorphPreludePolicy::Low7,
        MorphPreludePolicy::Full8,
    ] {
        for &counter in &[1u64, 42, MORPH_MAX_COUNTER] {
            let prelude =
                generate_tcp_prelude(policy, &nonce, identity, counter, &keys).expect("encode");
            if policy == MorphPreludePolicy::Low7 {
                assert!(
                    prelude.iter().all(|&b| b <= 0x7f),
                    "low7 prelude must keep bit 7 clear on all 64 wire bytes"
                );
            }
            if policy == MorphPreludePolicy::Fade {
                assert!(
                    prelude[..8].iter().all(|&b| (0x20..=0x7e).contains(&b)),
                    "fade prelude [0..8) must always be printable ASCII"
                );
                assert!(
                    prelude[..16].iter().all(|&b| b <= 0x7f),
                    "fade prelude [0..16) must always stay within 7-bit ASCII"
                );
            }
            let decoded =
                verify_and_decode_tcp_prelude(&prelude, &nonce, &keys).expect("valid prelude");
            assert_eq!(decoded, (identity, counter));
        }

        let udp_prelude = generate_udp_prelude(policy).expect("udp prelude");
        match policy {
            MorphPreludePolicy::Fade => {
                assert!(udp_prelude[..2].iter().all(|&b| (0x20..=0x7e).contains(&b)));
                assert!(udp_prelude[2..10].iter().all(|&b| b <= 0x7f));
            }
            MorphPreludePolicy::Low7 => {
                assert!(udp_prelude.iter().all(|&b| b <= 0x7f));
            }
            MorphPreludePolicy::Full8 => {
                assert_eq!(udp_prelude.len(), 12);
            }
        }
    }

    // Verify exact preservation of prefix [0..32) and bit 7 of tail [32..64).
    let mut base = [0u8; 64];
    for (idx, slot) in base.iter_mut().enumerate() {
        *slot = u8::try_from((idx * 37 + 13) & 0xff).expect("fits u8");
    }
    let encoded =
        encode_tcp_prelude_with_base(base, &nonce, identity, 99, &keys).expect("encode base");
    assert_eq!(&encoded[..32], &base[..32]);
    for idx in 32..64 {
        assert_eq!(encoded[idx] & 0x80, base[idx] & 0x80);
    }

    // Flipping any bit in prelude or nonce must fail constant-time authentication.
    for byte_idx in 0..64 {
        for bit in [0u8, 6, 7] {
            let mut tampered = encoded;
            tampered[byte_idx] ^= 1u8 << bit;
            assert_eq!(
                verify_and_decode_tcp_prelude(&tampered, &nonce, &keys),
                Err(MorphPreludeError::AuthenticationFailed)
            );
        }
    }
    let mut bad_nonce = nonce;
    bad_nonce[11] ^= 0x01;
    assert_eq!(
        verify_and_decode_tcp_prelude(&encoded, &bad_nonce, &keys),
        Err(MorphPreludeError::AuthenticationFailed)
    );

    // One-shot client header helper test.
    let seq = MorphSequence::new_random().expect("random sequence");
    let (header, hdr_nonce, hdr_id, hdr_ctr) =
        generate_tcp_client_header(MorphPreludePolicy::Fade, &seq, &keys).expect("client header");
    assert_eq!(hdr_ctr, 1);
    let pre_arr: [u8; 64] = header[..64].try_into().expect("64B");
    assert_eq!(&header[64..76], &hdr_nonce);
    assert_eq!(
        verify_and_decode_tcp_prelude(&pre_arr, &hdr_nonce, &keys),
        Ok((hdr_id, 1))
    );
}

#[test]
fn replay_two_phase_commit_non_commit_on_malformed_client_hello_and_concurrency() {
    let registry = Arc::new(MorphReplayRegistry::new());
    let id = 0xCAFE_BABE_1234_5678;

    // Phase 1 precheck mutates nothing.
    assert_eq!(registry.precheck(id, 7), Ok(()));
    assert_eq!(registry.precheck(id, 7), Ok(()));
    assert_eq!(registry.retained_identities(), 0);

    // Malformed ClientHello (e.g. TLS Alert record 21 instead of Handshake 22) fails
    // before recheck_and_commit is called, leaving counter 7 uncommitted!
    let mut bad_inspector = ClientHelloInspector::new();
    assert_eq!(
        bad_inspector.feed_tls13(&[21, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]),
        Err(ClientHelloError::InvalidContentType(21))
    );
    assert_eq!(registry.precheck(id, 7), Ok(()));

    // Valid multi-record TLS 1.3 ClientHello streamed 3 bytes at a time passes,
    // and concurrent threads attempting to commit (id, 7) commit at most once.
    let valid_records = build_tls13_client_hello_records(1500, 600);
    let mut inspector = ClientHelloInspector::new();
    let mut final_status = ClientHelloStatus::NeedMoreBytes;
    for chunk in valid_records.chunks(3) {
        final_status = inspector.feed_tls13(chunk).expect("valid chunk");
    }
    assert_eq!(
        final_status,
        ClientHelloStatus::Valid {
            offers_tls13: true,
            record_bytes: valid_records.len(),
        }
    );

    let threads = 12usize;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let reg = Arc::clone(&registry);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            bar.wait();
            reg.recheck_and_commit(id, 7).is_ok()
        }));
    }
    let committed_count = handles
        .into_iter()
        .map(|h| h.join().expect("thread join"))
        .filter(|&ok| ok)
        .count();
    assert_eq!(committed_count, 1, "concurrent identical counter must commit once");
    assert_eq!(
        registry.precheck(id, 7),
        Err(MorphReplayError::ReplayedOrOutOfWindow)
    );
}

#[test]
fn replay_1024_bit_sliding_window_and_16384_fifo_eviction() {
    let registry = MorphReplayRegistry::new();
    let id = 0x99;

    assert_eq!(
        registry.precheck(id, 0),
        Err(MorphReplayError::InvalidCounter)
    );
    assert_eq!(
        registry.recheck_and_commit(id, MORPH_MAX_COUNTER + 1),
        Err(MorphReplayError::InvalidCounter)
    );

    // Commit initial counter 2000.
    assert_eq!(registry.recheck_and_commit(id, 2000), Ok(()));
    assert_eq!(
        registry.recheck_and_commit(id, 2000),
        Err(MorphReplayError::ReplayedOrOutOfWindow)
    );

    // Window boundary W = 1024:
    // highest - counter < 1024 => 2000 - 977 = 1023 (valid); 2000 - 976 = 1024 (expired).
    assert_eq!(
        registry.precheck(id, 976),
        Err(MorphReplayError::ReplayedOrOutOfWindow)
    );
    assert_eq!(registry.precheck(id, 977), Ok(()));
    assert_eq!(registry.recheck_and_commit(id, 977), Ok(()));
    assert_eq!(
        registry.recheck_and_commit(id, 977),
        Err(MorphReplayError::ReplayedOrOutOfWindow)
    );

    // Cross-word shifts: +1, +64, +65, and >1024 jump.
    assert_eq!(registry.recheck_and_commit(id, 1950), Ok(()));
    assert_eq!(registry.recheck_and_commit(id, 2065), Ok(())); // shift = 65
    // 1950 is still in window (2065 - 1950 = 115 < 1024) and must remain marked!
    assert_eq!(
        registry.precheck(id, 1950),
        Err(MorphReplayError::ReplayedOrOutOfWindow)
    );
    // 2000 is also still marked (2065 - 2000 = 65 < 1024)!
    assert_eq!(
        registry.precheck(id, 2000),
        Err(MorphReplayError::ReplayedOrOutOfWindow)
    );
    // Unseen 2001 within window is still accepted!
    assert_eq!(registry.recheck_and_commit(id, 2001), Ok(()));
    // Jump by >= 1024 discards all old marks.
    assert_eq!(registry.recheck_and_commit(id, 5000), Ok(()));
    assert_eq!(
        registry.precheck(id, 3976),
        Err(MorphReplayError::ReplayedOrOutOfWindow)
    );
    assert_eq!(registry.recheck_and_commit(id, 3977), Ok(()));

    // Full 16,384 FIFO eviction verification: updating identity 1's window must NOT
    // refresh its FIFO position (strict FIFO, not LRU).
    let fifo_reg = MorphReplayRegistry::new();
    for ident in 1..=(MORPH_REPLAY_MAX_IDENTITIES as u64) {
        assert_eq!(fifo_reg.recheck_and_commit(ident, 10), Ok(()));
    }
    assert_eq!(fifo_reg.retained_identities(), MORPH_REPLAY_MAX_IDENTITIES);
    // Advance identity 1 to counter 11 while still retained.
    assert_eq!(fifo_reg.recheck_and_commit(1, 11), Ok(()));
    // Insert 16,385th identity -> evicts identity 1 (oldest FIFO entry).
    let newest = (MORPH_REPLAY_MAX_IDENTITIES as u64) + 1;
    assert_eq!(fifo_reg.recheck_and_commit(newest, 1), Ok(()));
    assert_eq!(fifo_reg.retained_identities(), MORPH_REPLAY_MAX_IDENTITIES);
    // Identity 1's history was evicted, so counter 10 is accepted fresh; identity 2 is still retained!
    assert_eq!(
        fifo_reg.precheck(2, 10),
        Err(MorphReplayError::ReplayedOrOutOfWindow)
    );
    assert_eq!(fifo_reg.precheck(1, 10), Ok(()));
}
