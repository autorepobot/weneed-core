// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

const EMPTY_SHA224: &str = "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f";
const ABC_SHA224: &str = "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7";

fn domain(name: &[u8], port: u16) -> Destination {
    Destination::new(Address::domain(name).unwrap(), port)
}

fn ipv4(octets: [u8; 4], port: u16) -> Destination {
    Destination::new(Address::Ipv4(Ipv4Addr::from(octets)), port)
}

fn ipv6(port: u16) -> Destination {
    Destination::new(
        Address::Ipv6("2001:db8::1".parse::<Ipv6Addr>().unwrap()),
        port,
    )
}

fn complete<T>(status: DecodeStatus<T>) -> (T, usize) {
    match status {
        DecodeStatus::Complete { value, consumed } => (value, consumed),
        DecodeStatus::NeedMore { minimum } => panic!("incomplete frame: need {minimum}"),
    }
}

#[test]
fn sha224_uses_raw_password_bytes_and_fixed_lowercase_vectors() {
    assert_eq!(password_hash_hex(b"").as_bytes(), EMPTY_SHA224.as_bytes());
    assert_eq!(password_hash_hex(b"abc").as_bytes(), ABC_SHA224.as_bytes());
    assert_eq!(password_hash_hex(b"abc").into_bytes().len(), 56);
    assert!(
        password_hash_hex(b"abc")
            .as_bytes()
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
    );
    assert!(!format!("{:?}", password_hash_hex(b"abc")).contains(ABC_SHA224));
}

#[test]
fn precomputed_hash_matches_raw_request_and_header_only_first_writes() {
    let password = b"abc";
    let generated = password_hash_hex(password);
    let from_value = PasswordHash::from_wire_bytes(generated.into_bytes()).unwrap();
    let from_ref = PasswordHash::from_wire_bytes_ref(generated.as_bytes()).unwrap();
    assert_eq!(from_value, generated);
    assert_eq!(from_ref, generated);
    assert_eq!(from_value.as_bytes(), ABC_SHA224.as_bytes());

    let target = domain(b"example.com", 8080);
    for command in [Command::TcpConnect, Command::UdpAssociate] {
        let raw = encode_request_header(password, command, &target).unwrap();
        let precomputed =
            encode_request_header_with_hash(&from_value, command, &target).unwrap();
        assert_eq!(precomputed, raw);
        assert!(precomputed.starts_with(ABC_SHA224.as_bytes()));
    }

    let raw_tcp = FirstWrite::tcp_header(password, &target).unwrap();
    let hash_tcp = FirstWrite::tcp_header_with_hash(&from_value, &target).unwrap();
    assert_eq!(hash_tcp.as_bytes(), raw_tcp.as_bytes());

    let raw_udp = FirstWrite::udp_association_header(password, &target).unwrap();
    let hash_udp = FirstWrite::udp_association_header_with_hash(&from_value, &target).unwrap();
    assert_eq!(hash_udp.as_bytes(), raw_udp.as_bytes());
}

#[test]
fn precomputed_hash_rejects_uppercase_and_nonhex_at_any_position() {
    let valid = password_hash_hex(b"").into_bytes();

    let mut uppercase = valid;
    uppercase[PASSWORD_HASH_HEX_LEN - 1] = b'F';
    assert_eq!(
        PasswordHash::from_wire_bytes(uppercase),
        Err(ProtocolError::InvalidPasswordHex {
            index: PASSWORD_HASH_HEX_LEN - 1
        })
    );

    let mut nonhex = valid;
    nonhex[27] = b'g';
    assert_eq!(
        PasswordHash::from_wire_bytes_ref(&nonhex),
        Err(ProtocolError::InvalidPasswordHex { index: 27 })
    );

    let mut non_ascii = valid;
    non_ascii[0] = 0xff;
    assert_eq!(
        PasswordHash::from_wire_bytes(non_ascii),
        Err(ProtocolError::InvalidPasswordHex { index: 0 })
    );
}

#[test]
fn precomputed_hash_matches_raw_header_payload_and_udp_first_packet() {
    let password = b"abc";
    let hash = PasswordHash::from_wire_bytes(password_hash_hex(password).into_bytes()).unwrap();
    let target = domain(b"tcp.example", 443);
    let payload = b"\x00first payload";

    let raw_tcp = FirstWrite::tcp_header_and_payload(password, &target, payload).unwrap();
    let hash_tcp =
        FirstWrite::tcp_header_and_payload_with_hash(&hash, &target, payload).unwrap();
    assert_eq!(hash_tcp.as_bytes(), raw_tcp.as_bytes());
    assert!(hash_tcp.as_bytes().starts_with(ABC_SHA224.as_bytes()));

    let association = ipv4([127, 0, 0, 1], 1080);
    let first_target = domain(b"udp.example", 53);
    let raw_udp =
        FirstWrite::udp_association_and_packet(password, &association, &first_target, payload)
            .unwrap();
    let hash_udp = FirstWrite::udp_association_and_packet_with_hash(
        &hash,
        &association,
        &first_target,
        payload,
    )
    .unwrap();
    assert_eq!(hash_udp.as_bytes(), raw_udp.as_bytes());
    assert!(hash_udp.as_bytes().starts_with(ABC_SHA224.as_bytes()));
}

#[test]
fn tcp_domain_request_matches_complete_golden_bytes() {
    let expected: &[u8] = b"d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f\r\n\x01\x03\x0bexample.com\x1f\x90\r\n";
    let encoded = FirstWrite::tcp_header(b"", &domain(b"example.com", 8080)).unwrap();
    assert_eq!(encoded.as_bytes(), expected);
    assert_eq!(encoded.len(), expected.len());
    assert!(!encoded.is_empty());
    assert!(!format!("{encoded:?}").contains(EMPTY_SHA224));

    let (decoded, consumed) = complete(decode_request_header(expected).unwrap());
    assert_eq!(consumed, expected.len());
    assert_eq!(decoded.command, Command::TcpConnect);
    assert_eq!(decoded.password_hash.as_bytes(), EMPTY_SHA224.as_bytes());
    assert_eq!(decoded.destination, domain(b"example.com", 8080));
    assert!(matches!(
        decoded.destination.address,
        Address::Domain(ref name) if name.as_ref() == b"example.com"
    ));
}

#[test]
fn udp_association_and_first_packet_match_one_golden_buffer() {
    let association = ipv4([127, 0, 0, 1], 1080);
    let first_target = domain(b"example.com", 53);
    let expected: &[u8] = b"d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f\r\n\x03\x01\x7f\x00\x00\x01\x04\x38\r\n\x03\x0bexample.com\x00\x35\x00\x03\r\nabc";
    let encoded =
        FirstWrite::udp_association_and_packet(b"", &association, &first_target, b"abc")
            .unwrap();
    assert_eq!(encoded.as_bytes(), expected);

    let (request, request_len) = complete(decode_request_header(expected).unwrap());
    assert_eq!(request.command, Command::UdpAssociate);
    assert_eq!(request.destination, association);
    let (packet, packet_len) = complete(decode_udp_packet(&expected[request_len..]).unwrap());
    assert_eq!(request_len + packet_len, expected.len());
    assert_eq!(packet.destination, first_target);
    assert_ne!(packet.destination, request.destination);
    assert_eq!(packet.payload, b"abc");

    let header_only = FirstWrite::udp_association_header(b"", &association).unwrap();
    assert_eq!(header_only.as_bytes(), &expected[..request_len]);
    assert_eq!(encoded.into_bytes(), expected);
}

#[test]
fn tcp_header_and_payload_are_one_owned_first_write() {
    let target = ipv4([192, 0, 2, 10], 443);
    let header = FirstWrite::tcp_header(b"raw\0password", &target).unwrap();
    let combined =
        FirstWrite::tcp_header_and_payload(b"raw\0password", &target, b"\x00payload").unwrap();
    assert_eq!(&combined.as_bytes()[..header.len()], header.as_bytes());
    assert_eq!(&combined.as_bytes()[header.len()..], b"\x00payload");
    assert_eq!(combined.len(), header.len() + 8);
}

#[test]
fn udp_ipv4_golden_and_big_endian_fields_are_exact() {
    let encoded = encode_udp_packet(&ipv4([192, 0, 2, 1], 53), b"x").unwrap();
    assert_eq!(encoded, [1, 192, 0, 2, 1, 0, 53, 0, 1, 13, 10, b'x']);
    let (decoded, consumed) = complete(decode_udp_packet(&encoded).unwrap());
    assert_eq!(consumed, encoded.len());
    assert_eq!(decoded.destination, ipv4([192, 0, 2, 1], 53));
    assert_eq!(decoded.payload, b"x");
}

#[test]
fn udp_ipv6_golden_and_big_endian_fields_are_exact() {
    let encoded = encode_udp_packet(&ipv6(65_535), &[]).unwrap();
    assert_eq!(
        encoded,
        [
            4, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, 0xff, 0, 0,
            13, 10,
        ]
    );
    let (decoded, consumed) = complete(decode_udp_packet(&encoded).unwrap());
    assert_eq!(consumed, 23);
    assert_eq!(decoded.destination, ipv6(65_535));
    assert_eq!(decoded.payload, [] as [u8; 0]);
}

#[test]
fn domain_length_bounds_and_validation_apply_to_encode_and_decode() {
    let one = encode_udp_packet(&domain(b"a", 0x1234), b"").unwrap();
    assert_eq!(&one[..6], &[3, 1, b'a', 0x12, 0x34, 0]);
    assert_eq!(one.len(), 1 + 1 + 1 + 2 + 2 + 2);

    let long_name = vec![b'a'; 255];
    let encoded = encode_udp_packet(&domain(&long_name, 1), b"").unwrap();
    assert_eq!(encoded[1], 255);
    assert_eq!(encoded.len(), 1 + 1 + 255 + 2 + 2 + 2);

    let too_long = Destination::new(Address::Domain(vec![b'a'; 256].into_boxed_slice()), 1);
    assert_eq!(
        encode_udp_packet(&too_long, b""),
        Err(ProtocolError::DomainTooLong { length: 256 })
    );
    let empty = Destination::new(Address::Domain(Box::new([])), 1);
    assert_eq!(
        encode_udp_packet(&empty, b""),
        Err(ProtocolError::EmptyDomain)
    );
    for invalid in [
        b"\xff".as_slice(),
        "例".as_bytes(),
        b"has space",
        b"line\nfeed",
        b"nul\0byte",
    ] {
        assert!(matches!(
            Address::domain(invalid),
            Err(ProtocolError::InvalidDomainByte { .. })
        ));
    }

    assert_eq!(decode_udp_packet(&[3, 0]), Err(ProtocolError::EmptyDomain));
    assert_eq!(
        decode_udp_packet(&[3, 1, 0xff, 0, 53, 0, 0, 13, 10]),
        Err(ProtocolError::InvalidDomainByte { index: 0 })
    );
}

#[test]
fn udp_payload_boundaries_exclude_address_header_overhead() {
    for payload_len in [0, 1, MAX_UDP_PAYLOAD_LEN] {
        let payload = vec![0x5a; payload_len];
        let encoded = encode_udp_packet(&ipv4([203, 0, 113, 8], 9_000), &payload).unwrap();
        assert_eq!(encoded.len(), payload_len + 11);
        let encoded_length = u16::try_from(payload_len).unwrap().to_be_bytes();
        assert_eq!(&encoded[7..9], &encoded_length);
        assert_eq!(&encoded[9..11], CRLF);
        assert_eq!(&encoded[11..], payload);
        let (decoded, consumed) = complete(decode_udp_packet(&encoded).unwrap());
        assert_eq!(consumed, encoded.len());
        assert_eq!(decoded.payload, payload);
        assert_eq!(decoded.payload.len(), payload_len);
    }

    let domain_packet = encode_udp_packet(&domain(b"example.com", 53), b"").unwrap();
    assert_eq!(domain_packet.len(), 19);
    let ipv6_packet = encode_udp_packet(&ipv6(53), b"").unwrap();
    assert_eq!(ipv6_packet.len(), 23);
}

#[test]
fn oversized_udp_encode_is_rejected_before_any_buffer_is_returned() {
    let payload = vec![0x11; MAX_UDP_PAYLOAD_LEN + 1];
    assert_eq!(
        encode_udp_packet(&ipv4([127, 0, 0, 1], 53), &payload),
        Err(ProtocolError::PayloadTooLarge { length: 8193 })
    );

    let invalid_association = Destination::new(Address::Domain(Box::new([])), 1);
    assert!(matches!(
        FirstWrite::udp_association_and_packet(
            b"secret",
            &invalid_association,
            &ipv4([127, 0, 0, 1], 53),
            &payload,
        ),
        Err(ProtocolError::PayloadTooLarge { length: 8193 })
    ));
    let hash = password_hash_hex(b"secret");
    assert!(matches!(
        FirstWrite::udp_association_and_packet_with_hash(
            &hash,
            &invalid_association,
            &ipv4([127, 0, 0, 1], 53),
            &payload,
        ),
        Err(ProtocolError::PayloadTooLarge { length: 8193 })
    ));
}

#[test]
fn oversized_udp_decode_is_fatal_and_cannot_be_reinterpreted() {
    let mut oversized = vec![1, 127, 0, 0, 1, 0, 53];
    oversized.extend_from_slice(&8193_u16.to_be_bytes());
    assert_eq!(
        decode_udp_packet(&oversized),
        Err(ProtocolError::PayloadTooLarge { length: 8193 })
    );

    let mut decoder = UdpDecoder::new();
    assert_eq!(
        decoder.push(&oversized),
        Err(ProtocolError::PayloadTooLarge { length: 8193 })
    );
    assert!(decoder.is_terminated());
    assert_eq!(decoder.buffered_len(), 0);
    let valid = encode_udp_packet(&ipv4([127, 0, 0, 1], 53), b"ok").unwrap();
    assert_eq!(
        decoder.push(&valid),
        Err(ProtocolError::UdpDecoderTerminated)
    );
    assert_eq!(decoder.finish(), Err(ProtocolError::UdpDecoderTerminated));
}

#[test]
fn udp_decoder_handles_every_byte_boundary_and_preserves_targets() {
    let targets = [
        ipv4([192, 0, 2, 1], 53),
        domain(b"two.example", 1_234),
        ipv6(65_535),
    ];
    let frames = [
        encode_udp_packet(&targets[0], b"one").unwrap(),
        encode_udp_packet(&targets[1], b"").unwrap(),
        encode_udp_packet(&targets[2], &[0, 1, 2, 255]).unwrap(),
    ];
    let wire = frames.concat();
    let mut decoder = UdpDecoder::new();
    let mut packets = Vec::new();
    for byte in &wire {
        packets.extend(decoder.push(&[*byte]).unwrap());
    }
    assert_eq!(packets.len(), 3);
    for (packet, target) in packets.iter().zip(targets) {
        assert_eq!(packet.destination, target);
    }
    assert_eq!(packets[0].payload, b"one");
    assert_eq!(packets[1].payload, [] as [u8; 0]);
    assert_eq!(packets[2].payload, [0, 1, 2, 255]);
    assert!(matches!(
        packets[1].destination.address,
        Address::Domain(ref name) if name.as_ref() == b"two.example"
    ));
    assert_eq!(decoder.buffered_len(), 0);
    decoder.finish().unwrap();
}

#[test]
fn udp_decoder_drains_multiple_coalesced_frames_across_reads() {
    let first = encode_udp_packet(&domain(b"first.example", 80), b"first").unwrap();
    let second = encode_udp_packet(&ipv4([198, 51, 100, 2], 443), b"second").unwrap();
    let third = encode_udp_packet(&domain(b"third.example", 53), b"third").unwrap();
    let wire = [first, second, third].concat();

    let mut decoder = UdpDecoder::new();
    assert_eq!(decoder.push(&wire[..2]).unwrap(), [] as [Packet; 0]);
    let packets = decoder.push(&wire[2..]).unwrap();
    assert_eq!(packets.len(), 3);
    assert_eq!(packets[0].destination, domain(b"first.example", 80));
    assert_eq!(packets[1].destination, ipv4([198, 51, 100, 2], 443));
    assert_eq!(packets[2].destination, domain(b"third.example", 53));
    decoder.finish().unwrap();
}

#[test]
fn every_nonempty_truncated_udp_prefix_is_detected_at_eof() {
    let frame = encode_udp_packet(&domain(b"truncate.example", 53), b"payload").unwrap();
    for cut in 1..frame.len() {
        let mut decoder = UdpDecoder::new();
        assert_eq!(decoder.push(&frame[..cut]).unwrap(), [] as [Packet; 0]);
        assert_eq!(decoder.buffered_len(), cut);
        assert!(matches!(
            decoder.finish(),
            Err(ProtocolError::Truncated {
                frame: FrameKind::UdpPacket,
                available,
                ..
            }) if available == cut
        ));
    }
}

#[test]
fn request_decode_reports_need_more_for_every_truncated_prefix() {
    let frame = FirstWrite::tcp_header(b"", &domain(b"example.com", 8080))
        .unwrap()
        .into_bytes();
    for cut in 0..frame.len() {
        assert!(matches!(
            decode_request_header(&frame[..cut]),
            Ok(DecodeStatus::NeedMore { .. })
        ));
    }
    let extra = [frame.as_slice(), b"payload"].concat();
    let (_, consumed) = complete(decode_request_header(&extra).unwrap());
    assert_eq!(consumed, frame.len());
    assert_eq!(&extra[consumed..], b"payload");
}

#[test]
fn malformed_atyp_command_hash_and_crlf_are_strict_errors() {
    assert_eq!(
        decode_udp_packet(&[2]),
        Err(ProtocolError::UnsupportedAddressType { atyp: 2 })
    );
    let mut decoder = UdpDecoder::new();
    assert_eq!(
        decoder.push(&[2]),
        Err(ProtocolError::UnsupportedAddressType { atyp: 2 })
    );
    assert_eq!(decoder.push(&[]), Err(ProtocolError::UdpDecoderTerminated));

    let request = FirstWrite::tcp_header(b"", &ipv4([127, 0, 0, 1], 80))
        .unwrap()
        .into_bytes();

    let mut bad_command = request.clone();
    bad_command[58] = 2;
    assert_eq!(
        decode_request_header(&bad_command),
        Err(ProtocolError::UnsupportedCommand { command: 2 })
    );

    let mut bad_hash = request.clone();
    bad_hash[0] = b'D';
    assert_eq!(
        decode_request_header(&bad_hash),
        Err(ProtocolError::InvalidPasswordHex { index: 0 })
    );

    let mut bad_password_crlf = request.clone();
    bad_password_crlf[56] = b'\n';
    assert_eq!(
        decode_request_header(&bad_password_crlf),
        Err(ProtocolError::InvalidCrlf {
            context: CrlfContext::Password
        })
    );

    let mut bad_request_crlf = request;
    let last = bad_request_crlf.len() - 1;
    bad_request_crlf[last] = b'X';
    assert_eq!(
        decode_request_header(&bad_request_crlf),
        Err(ProtocolError::InvalidCrlf {
            context: CrlfContext::Request
        })
    );

    let mut packet = encode_udp_packet(&ipv4([127, 0, 0, 1], 80), b"").unwrap();
    packet[9] = b'\n';
    assert_eq!(
        decode_udp_packet(&packet),
        Err(ProtocolError::InvalidCrlf {
            context: CrlfContext::UdpPacket
        })
    );
}

#[test]
fn complete_udp_prefix_is_returned_before_deferred_bad_frame_error() {
    let valid = encode_udp_packet(&ipv4([127, 0, 0, 1], 53), b"prefix").unwrap();
    let mut invalid_atyp = valid.clone();
    invalid_atyp.push(2);
    let mut decoder = UdpDecoder::new();
    let packets = decoder.push(&invalid_atyp).unwrap();
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].payload, b"prefix");
    assert!(decoder.is_terminated());
    assert_eq!(
        decoder.push(&[]),
        Err(ProtocolError::UnsupportedAddressType { atyp: 2 })
    );
    assert_eq!(
        decoder.push(&[]),
        Err(ProtocolError::UdpDecoderTerminated)
    );

    let mut oversized = valid;
    oversized.extend_from_slice(&[1, 127, 0, 0, 1, 0, 53, 0x20, 0x01]);
    let mut decoder = UdpDecoder::new();
    assert_eq!(decoder.push(&oversized).unwrap().len(), 1);
    assert_eq!(
        decoder.finish(),
        Err(ProtocolError::PayloadTooLarge { length: 8193 })
    );
}

#[test]
fn empty_incremental_input_and_clean_eof_are_well_defined() {
    let mut decoder = UdpDecoder::new();
    assert_eq!(decoder.push(&[]).unwrap(), [] as [Packet; 0]);
    assert_eq!(decoder.buffered_len(), 0);
    assert!(!decoder.is_terminated());
    decoder.finish().unwrap();
}

#[test]
fn incremental_hex_prefix_fast_fails_before_58_bytes() {
    let mut prefix = Vec::from(ABC_SHA224.as_bytes());
    prefix.extend_from_slice(CRLF);
    for split in 0..prefix.len() {
        assert_eq!(
            validate_hex_prefix_incremental(&prefix[..split]),
            HexPrefixStatus::NeedMore
        );
    }
    let status = validate_hex_prefix_incremental(&prefix);
    assert_eq!(
        status,
        HexPrefixStatus::ReadyHash(password_hash_hex(b"abc"))
    );
    assert!(!format!("{status:?}").contains(ABC_SHA224));

    assert_eq!(
        validate_hex_prefix_incremental(b"GET / HTTP/1.1"),
        HexPrefixStatus::InvalidPrefix
    );
    assert_eq!(
        validate_hex_prefix_incremental(&prefix[..6].to_ascii_uppercase()),
        HexPrefixStatus::InvalidPrefix
    );
    assert_eq!(
        validate_hex_prefix_incremental(b"A"),
        HexPrefixStatus::InvalidPrefix
    );
    let mut bad_cr = prefix.clone();
    bad_cr[56] = b'\n';
    assert_eq!(
        validate_hex_prefix_incremental(&bad_cr[..57]),
        HexPrefixStatus::InvalidPrefix
    );
    let mut bad_lf = prefix;
    bad_lf[57] = b' ';
    assert_eq!(
        validate_hex_prefix_incremental(&bad_lf),
        HexPrefixStatus::InvalidPrefix
    );
}

#[test]
fn mux_sub_header_round_trip_and_anti_nesting() {
    let tcp_target = domain(b"example.com", 443);
    let encoded_tcp = encode_mux_sub_header(Command::TcpConnect, &tcp_target).unwrap();
    assert!(matches!(
        decode_mux_sub_header(&encoded_tcp[..3]).unwrap(),
        DecodeStatus::NeedMore { .. }
    ));
    let (decoded_tcp, consumed) = complete(decode_mux_sub_header(&encoded_tcp).unwrap());
    assert_eq!(consumed, encoded_tcp.len());
    assert_eq!(decoded_tcp, (Command::TcpConnect, tcp_target));

    let udp_target = ipv6(53);
    let encoded_udp = encode_mux_sub_header(Command::UdpAssociate, &udp_target).unwrap();
    let (decoded_udp, consumed) = complete(decode_mux_sub_header(&encoded_udp).unwrap());
    assert_eq!(consumed, encoded_udp.len());
    assert_eq!(decoded_udp, (Command::UdpAssociate, udp_target));

    assert_eq!(
        encode_mux_sub_header(Command::Mux, &ipv4([1, 1, 1, 1], 443)),
        Err(ProtocolError::UnsupportedCommand { command: CMD_MUX })
    );
    let mut nested = vec![CMD_MUX, ATYP_IPV4, 1, 1, 1, 1, 0, 53];
    assert_eq!(
        decode_mux_sub_header(&nested),
        Err(ProtocolError::UnsupportedCommand { command: CMD_MUX })
    );
    nested.clear();
}

#[test]
fn native_udp_supports_0_to_65535_bytes_while_legacy_caps_at_8192() {
    let target = ipv4([8, 8, 8, 8], 53);
    for len in [0_usize, 8193, MAX_NATIVE_UDP_PAYLOAD_LEN] {
        let payload = vec![0x5a_u8; len];
        let wire = encode_native_udp_packet(&target, &payload).unwrap();
        let (pkt, consumed) = complete(decode_native_udp_packet(&wire).unwrap());
        assert_eq!(consumed, wire.len());
        assert_eq!(pkt.destination, target);
        assert_eq!(pkt.payload.len(), len);

        let mut decoder = UdpDecoder::new_native();
        let split = wire.len() / 2;
        let mut out = decoder.push(&wire[..split]).unwrap();
        out.extend(decoder.push(&wire[split..]).unwrap());
        decoder.finish().unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].payload.len(), len);
    }

    let too_big = vec![0x11_u8; MAX_NATIVE_UDP_PAYLOAD_LEN + 1];
    assert_eq!(
        encode_native_udp_packet(&target, &too_big),
        Err(ProtocolError::PayloadTooLarge {
            length: MAX_NATIVE_UDP_PAYLOAD_LEN + 1
        })
    );

    let mid = encode_native_udp_packet(&target, &vec![0x22; 8193]).unwrap();
    assert_eq!(
        decode_udp_packet(&mid),
        Err(ProtocolError::PayloadTooLarge { length: 8193 })
    );
    let mut legacy_decoder = UdpDecoder::new();
    assert_eq!(
        legacy_decoder.push(&mid),
        Err(ProtocolError::PayloadTooLarge { length: 8193 })
    );
}

#[test]
fn vision_commands_and_sync_marker_contract() {
    let hash = password_hash_hex(b"secret-pw");
    let dst = domain(b"target.example", 443);

    let tcp_hdr = FirstWrite::vision_tcp_header_with_hash(&hash, &dst)
        .unwrap()
        .into_bytes();
    assert_eq!(tcp_hdr[PASSWORD_HASH_HEX_LEN + 2], CMD_VISION_TCP);
    let (decoded_tcp, consumed_tcp) = complete(decode_request_header(&tcp_hdr).unwrap());
    assert_eq!(consumed_tcp, tcp_hdr.len());
    assert_eq!(decoded_tcp.command, Command::VisionTcp);
    assert_eq!(decoded_tcp.destination, dst);

    let xudp_hdr = FirstWrite::vision_xudp_header_with_hash(&hash)
        .unwrap()
        .into_bytes();
    assert_eq!(xudp_hdr.len(), PASSWORD_HASH_HEX_LEN + 2 + 1 + 2);
    assert_eq!(xudp_hdr[PASSWORD_HASH_HEX_LEN + 2], CMD_VISION_XUDP);
    assert!(matches!(
        decode_request_header(&xudp_hdr[..PASSWORD_HASH_HEX_LEN + 4]).unwrap(),
        DecodeStatus::NeedMore { .. }
    ));
    let (decoded_xudp, consumed_xudp) = complete(decode_request_header(&xudp_hdr).unwrap());
    assert_eq!(consumed_xudp, xudp_hdr.len());
    assert_eq!(decoded_xudp.command, Command::VisionXudp);

    for forbidden in [CMD_VISION_TCP, CMD_VISION_XUDP] {
        let sub = [forbidden, ATYP_IPV4, 1, 1, 1, 1, 0x01, 0xbb];
        assert_eq!(
            decode_mux_sub_header(&sub),
            Err(ProtocolError::UnsupportedCommand { command: forbidden })
        );
    }

    let m1 = trojan_vision_sync_marker(b"Alice-Pw ");
    let m2 = trojan_vision_sync_marker(b"Alice-Pw");
    let m3 = trojan_vision_sync_marker(b"alice-pw ");
    assert_ne!(m1, m2);
    assert_ne!(m1, m3);
    assert_eq!(m1, trojan_vision_sync_marker(b"Alice-Pw "));
}
