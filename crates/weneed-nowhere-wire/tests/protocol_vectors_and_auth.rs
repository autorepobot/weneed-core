// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(feature = "crypto")]

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hmac::{self, HMAC_SHA256};
use weneed_nowhere_wire::{
    AuthError, AuthFrame, AuthKeys, AuthRole, AuthTransport, EXPORTER_LABEL, EXPORTER_LABEL_STR,
    FLOW_ID_MAX, FlowId, FlowStart, MAX_CLIENT_BIDI_STREAM_ID, MAX_SERVER_BIDI_STREAM_ID,
    NowhereAddress, PureSha256, QuicFrameError, QuicStreamInitiator, RegistrationResult, Request,
    SetupResult, SharedKey, SharedKeyError, WireError, account_id, derive_handshake_timeout,
    hmac_sha256_pure, sha256_pure,
};

fn decode_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "hex length must be even");
    let mut out = Vec::with_capacity(hex.len() / 2);
    for &pair in hex.as_bytes().as_chunks::<2>().0 {
        let hi = char::from(pair[0])
            .to_digit(16)
            .expect("valid high hex nibble");
        let lo = char::from(pair[1])
            .to_digit(16)
            .expect("valid low hex nibble");
        let byte = u8::try_from((hi << 4) | lo).expect("fits in u8");
        out.push(byte);
    }
    out
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        write!(&mut out, "{b:02x}").expect("infallible String write");
    }
    out
}

#[test]
fn official_auth_vectors_and_constant_time_role_verification() {
    assert_eq!(EXPORTER_LABEL, b"EXPORTER-Nowhere-nw3-Auth");
    assert_eq!(EXPORTER_LABEL_STR, "EXPORTER-Nowhere-nw3-Auth");

    let key = SharedKey::parse("0123456789abcdef0123456789abcdef").expect("valid shared key");
    let auth_keys = AuthKeys::derive(&key);

    assert_eq!(
        encode_hex(auth_keys.salt()),
        "ac19b63a0ed76832917590b43802fe8ca5b13a7e09dbb78d3a6194b5b78223e5"
    );
    assert_eq!(
        encode_hex(auth_keys.auth_root()),
        "ec0a6b441f3cf02652e0e7d0c11806607bd1f74b69f83c6d3d329752c4995ff2"
    );
    assert_eq!(
        encode_hex(auth_keys.vector_key()),
        "1b5bddc7018f44cece1942211f94e5302c86827fda2e29bb4676ab667e5c95fb"
    );
    assert_eq!(
        encode_hex(auth_keys.egress_key()),
        "ed65a35aa30c34a39c0c64ec1e0fd6d2d29aab3b25e9b62076caf0227566b9ce"
    );

    let exporter_vec =
        decode_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    let exporter: [u8; 32] = exporter_vec.try_into().expect("32-byte exporter");

    let cases = [
        (
            AuthRole::Vector,
            AuthTransport::Tls,
            "1a26d8eb72ead8a223b54fd1f04f8e32",
        ),
        (
            AuthRole::Vector,
            AuthTransport::Quic,
            "7cbb323bd019bb51370c92a50a36a08f",
        ),
        (
            AuthRole::Egress,
            AuthTransport::Tls,
            "4c96702866b5d287ca58c7caffef0e0e",
        ),
        (
            AuthRole::Egress,
            AuthTransport::Quic,
            "6da768d4a7db51fde70970347401554c",
        ),
    ];

    for (role, transport, expected_hex) in cases {
        let frame = auth_keys.compute_frame(role, transport, &exporter);
        assert_eq!(encode_hex(frame.as_bytes()), expected_hex);

        let parsed = AuthFrame::try_from_slice(&decode_hex(expected_hex)).expect("16B frame");
        assert_eq!(frame, parsed);

        assert_eq!(
            auth_keys.authenticate_frame(frame.as_bytes(), transport, &exporter, true),
            Ok(role)
        );
        if role == AuthRole::Vector {
            assert_eq!(
                auth_keys.authenticate_frame(frame.as_bytes(), transport, &exporter, false),
                Ok(AuthRole::Vector)
            );
        } else {
            assert_eq!(
                auth_keys.authenticate_frame(frame.as_bytes(), transport, &exporter, false),
                Err(AuthError::EgressDisallowed)
            );
        }

        let wrong_transport = match transport {
            AuthTransport::Tls => AuthTransport::Quic,
            AuthTransport::Quic => AuthTransport::Tls,
        };
        assert_eq!(
            auth_keys.authenticate_frame(frame.as_bytes(), wrong_transport, &exporter, true),
            Err(AuthError::InvalidAuthFrame)
        );

        for bit in 0..128usize {
            let mut tampered = *frame.as_bytes();
            tampered[bit / 8] ^= 1u8 << (bit % 8);
            assert_eq!(
                auth_keys.authenticate_frame(&tampered, transport, &exporter, true),
                Err(AuthError::InvalidAuthFrame)
            );
        }
    }
}

#[test]
fn handshake_timeout_vector_and_shared_key_validation() {
    let key = SharedKey::parse("0123456789abcdef0123456789abcdef").expect("valid key");
    assert_eq!(
        derive_handshake_timeout(&key),
        Duration::from_millis(9100),
        "must match official 9100ms vector"
    );
    assert_eq!(key.derive_handshake_timeout(), Duration::from_millis(9100));

    let debug_text = format!("{key:?}");
    assert!(debug_text.contains("REDACTED"));
    assert!(!debug_text.contains("01234567"));

    let derived_account_id = key.account_id();
    assert_eq!(derived_account_id, account_id(&key));
    assert!(derived_account_id.starts_with("nowhere:"));
    assert_eq!(derived_account_id.len(), "nowhere:".len() + 12);
    assert!(
        derived_account_id["nowhere:".len()..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );

    assert_eq!(
        SharedKey::parse("0123456789ABCDEF0123456789abcdef"),
        Err(SharedKeyError::InvalidFormat)
    );
    assert_eq!(
        SharedKey::parse("0123456789abcdef0123456789abcde"),
        Err(SharedKeyError::InvalidFormat)
    );
    assert_eq!(
        SharedKey::parse("0123456789abcdef0123456789abcdef0"),
        Err(SharedKeyError::InvalidFormat)
    );
    assert_eq!(
        SharedKey::parse("0123456789abcdef0123456789abcdeg"),
        Err(SharedKeyError::InvalidFormat)
    );
    assert_eq!(
        AuthError::from(SharedKeyError::InvalidFormat),
        AuthError::InvalidSharedKeyFormat
    );
}

#[test]
fn pure_sha256_and_hmac_match_aws_lc_rs_bit_for_bit() {
    let data_lengths = [
        0usize, 1, 3, 31, 32, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 255, 513,
    ];
    let key_lengths = [0usize, 1, 16, 32, 63, 64, 65, 128, 131, 300];

    for &dlen in &data_lengths {
        let data: Vec<u8> = (0..dlen)
            .map(|idx| u8::try_from((idx * 37 + 19) & 0xff).expect("fits u8"))
            .collect();

        let expected_sha = digest(&SHA256, &data);
        assert_eq!(&sha256_pure(&data)[..], expected_sha.as_ref());

        // Also test prime-sized streaming chunks on PureSha256.
        for &step in &[1usize, 7, 13, 64] {
            let mut streaming = PureSha256::new();
            for chunk in data.chunks(step) {
                streaming.update(chunk);
            }
            assert_eq!(&streaming.finalize()[..], expected_sha.as_ref());
        }

        for &klen in &key_lengths {
            let key_bytes: Vec<u8> = (0..klen)
                .map(|idx| u8::try_from((idx * 53 + 7) & 0xff).expect("fits u8"))
                .collect();
            let aws_key = hmac::Key::new(HMAC_SHA256, &key_bytes);
            let expected_mac = hmac::sign(&aws_key, &data);
            assert_eq!(
                &hmac_sha256_pure(&key_bytes, &data)[..],
                expected_mac.as_ref(),
                "HMAC mismatch for key_len={klen}, data_len={dlen}"
            );
        }
    }
}

#[test]
fn official_flow_start_results_and_quic_stream_id_vectors() {
    assert_eq!(FlowStart::Tcp.encode(), 0x00);
    assert_eq!(FlowStart::Udp.encode(), 0x01);
    assert_eq!(FlowStart::decode(0x00), FlowStart::Tcp);
    assert_eq!(FlowStart::decode(0x01), FlowStart::Udp);
    assert_eq!(FlowStart::decode(0xfe), FlowStart::Tcp);
    assert_eq!(FlowStart::decode(0xff), FlowStart::Udp);

    assert_eq!(SetupResult::Ready.encode(), 0);
    assert_eq!(SetupResult::InvalidRequest.encode(), 1);
    assert_eq!(SetupResult::FlowLimit.encode(), 2);
    assert_eq!(SetupResult::DialFailed.encode(), 3);
    assert_eq!(SetupResult::InternalError.encode(), 4);
    for code in 0u8..=4 {
        let decoded = SetupResult::decode(code).expect("valid setup result");
        assert_eq!(decoded.encode(), code);
    }
    assert_eq!(
        SetupResult::decode(5),
        Err(WireError::InvalidSetupResult(5))
    );

    assert_eq!(RegistrationResult::Accepted.encode(), 0);
    assert_eq!(RegistrationResult::Busy.encode(), 1);
    assert_eq!(
        RegistrationResult::decode(0),
        Ok(RegistrationResult::Accepted)
    );
    assert_eq!(RegistrationResult::decode(1), Ok(RegistrationResult::Busy));
    assert_eq!(
        RegistrationResult::decode(2),
        Err(WireError::InvalidRegistrationResult(2))
    );

    // Valid vectors from vectors.json
    let valid_vectors = [
        (QuicStreamInitiator::Client, 0u64, 1u32),
        (QuicStreamInitiator::Client, 4, 2),
        (QuicStreamInitiator::Server, 1, 1),
        (
            QuicStreamInitiator::Client,
            MAX_CLIENT_BIDI_STREAM_ID,
            FLOW_ID_MAX,
        ),
        (
            QuicStreamInitiator::Server,
            MAX_SERVER_BIDI_STREAM_ID,
            FLOW_ID_MAX,
        ),
    ];
    for (initiator, stream_id, expected_flow) in valid_vectors {
        let fid =
            FlowId::from_quic_stream_id(stream_id, initiator).expect("valid QUIC stream vector");
        assert_eq!(fid.get(), expected_flow);
    }

    // Invalid stream IDs from vectors.json + direction & 64-bit truncation checks
    assert_eq!(
        FlowId::from_quic_stream_id(2, QuicStreamInitiator::Client),
        Err(QuicFrameError::UnidirectionalStream(2))
    );
    assert_eq!(
        FlowId::from_quic_stream_id(3, QuicStreamInitiator::Server),
        Err(QuicFrameError::UnidirectionalStream(3))
    );
    assert_eq!(
        FlowId::from_quic_stream_id(4_294_967_292, QuicStreamInitiator::Client),
        Err(QuicFrameError::FlowIdExhausted(4_294_967_292))
    );
    assert_eq!(
        FlowId::from_quic_stream_id(4_294_967_293, QuicStreamInitiator::Server),
        Err(QuicFrameError::FlowIdExhausted(4_294_967_293))
    );
    assert_eq!(
        FlowId::from_quic_stream_id(1, QuicStreamInitiator::Client),
        Err(QuicFrameError::WrongStreamInitiator {
            stream_id: 1,
            expected: QuicStreamInitiator::Client,
        })
    );
    assert_eq!(
        FlowId::from_quic_stream_id(0, QuicStreamInitiator::Server),
        Err(QuicFrameError::WrongStreamInitiator {
            stream_id: 0,
            expected: QuicStreamInitiator::Server,
        })
    );
    // High 64-bit value whose low 32 bits are 0 must NOT truncate to stream 0.
    let high_64 = 1u64 << 34;
    assert_eq!(
        FlowId::from_quic_stream_id(high_64, QuicStreamInitiator::Client),
        Err(QuicFrameError::FlowIdExhausted(high_64))
    );
}

#[test]
fn nowhere_address_and_request_encoding_and_idna_rules() {
    let v4 = NowhereAddress::ipv4(Ipv4Addr::new(198, 51, 100, 7), 443).expect("valid v4");
    let v4_bytes = v4.encode_to_vec();
    assert_eq!(v4_bytes, vec![0x01, 198, 51, 100, 7, 0x01, 0xbb]);
    assert_eq!(NowhereAddress::decode(&v4_bytes), Ok((v4.clone(), 7)));

    // IPv6 from SocketAddrV6 with nonzero scope_id strips scope_id to 16 octets.
    let scoped = SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
        8443,
        0,
        9,
    ));
    let v6 = NowhereAddress::from_socket_addr(scoped).expect("valid v6");
    let v6_bytes = v6.encode_to_vec();
    assert_eq!(v6_bytes.len(), 19);
    assert_eq!(v6_bytes[0], 0x04);
    assert_eq!(&v6_bytes[17..19], &8443u16.to_be_bytes());
    assert_eq!(NowhereAddress::decode(&v6_bytes), Ok((v6, 19)));

    // Explicit scope ID in host string is rejected.
    assert_eq!(
        NowhereAddress::from_host_port("fe80::1%eth0", 443),
        Err(WireError::Ipv6ScopeIdUnsupported)
    );

    // Unicode IDNA domain converts to ASCII Punycode before encoding.
    let idn = NowhereAddress::domain("\u{00fc}ber.\u{4f8b}\u{5b50}.example", 8080)
        .expect("valid IDNA domain");
    let idn_bytes = idn.encode_to_vec();
    assert_eq!(idn_bytes[0], 0x03);
    let (decoded_idn, used) = NowhereAddress::decode(&idn_bytes).expect("decode IDNA ASCII");
    assert_eq!(used, idn_bytes.len());
    assert_eq!(decoded_idn.to_string(), "xn--ber-goa.xn--fsqu00a.example:8080");

    // 253-byte max domain (three 63-byte labels + one 61-byte label + 3 dots = 253).
    let max_dom = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    assert_eq!(max_dom.len(), 253);
    let max_addr = NowhereAddress::domain(&max_dom, 53).expect("253-byte domain valid");
    assert_eq!(max_addr.encoded_len(), 257);

    // 254-byte domain rejected.
    let too_long_dom = format!("{max_dom}e");
    assert_eq!(
        NowhereAddress::domain(&too_long_dom, 53),
        Err(WireError::InvalidDomain)
    );

    // Invalid domains and zero ports rejected.
    for bad in [
        "",
        ".example.com",
        "example.com.",
        "example.com\u{3002}",
        "a..b.com",
        "-lead.example.com",
        "trail-.example.com",
        "under_score.example.com",
        &format!("{}.com", "x".repeat(64)),
    ] {
        assert_eq!(
            NowhereAddress::domain(bad, 443),
            Err(WireError::InvalidDomain),
            "domain {bad:?} must be rejected"
        );
    }
    assert_eq!(
        NowhereAddress::ipv4(Ipv4Addr::LOCALHOST, 0),
        Err(WireError::ZeroPort)
    );
    assert_eq!(
        NowhereAddress::ipv6(Ipv6Addr::LOCALHOST, 0),
        Err(WireError::ZeroPort)
    );
    assert_eq!(
        NowhereAddress::domain("example.com", 0),
        Err(WireError::ZeroPort)
    );

    // Raw non-ASCII bytes on wire must be rejected by decode without IDNA fallback.
    let raw_non_ascii = [0x03, 0x02, 0xc3, 0xbc, 0x01, 0xbb];
    assert_eq!(
        NowhereAddress::decode(&raw_non_ascii),
        Err(WireError::InvalidDomain)
    );

    // Request TCP & UDP round-trip + reserved FlowStart bits ignored on decode.
    let tcp_req = Request::Tcp(v4);
    let mut tcp_wire = tcp_req.encode_to_vec();
    tcp_wire[0] |= 0b1010_1110; // set reserved bits 7..=1, keep bit 0 = 0
    assert_eq!(
        Request::decode(&tcp_wire),
        Ok((tcp_req, tcp_wire.len()))
    );
    assert_eq!(
        Request::decode(&tcp_wire[..3]),
        Err(WireError::Incomplete)
    );
    assert_eq!(Request::decode(&[0b1100_0001, 0xaa]), Ok((Request::Udp, 1)));
}
