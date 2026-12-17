// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::{io, time::Duration};

use bytes::{BufMut, Bytes, BytesMut};
use http::{HeaderMap, HeaderValue, StatusCode, header::CONTENT_TYPE};

use super::*;

fn raw_message(body: &[u8]) -> Bytes {
    let mut output = BytesMut::with_capacity(body.len() + 5);
    output.put_u8(0);
    output.put_u32(u32::try_from(body.len()).unwrap());
    output.extend_from_slice(body);
    output.freeze()
}

fn drive(
    decoder: &mut MessageDecoder,
    input: &mut Bytes,
    output: &mut Vec<DecodedMessage>,
) -> Result<usize, WireError> {
    let mut yields = 0;
    loop {
        match decoder.decode(input)? {
            DecodeStep::Message(message) => output.push(message),
            DecodeStep::NeedInput => {
                assert!(input.is_empty());
                return Ok(yields);
            }
            DecodeStep::Yield => yields += 1,
        }
    }
}

fn decoded(mode: GrpcMode, mut input: Bytes) -> Result<Vec<DecodedMessage>, WireError> {
    let mut decoder = MessageDecoder::new(mode, WireLimits::default()).unwrap();
    let mut output = Vec::new();
    drive(&mut decoder, &mut input, &mut output)?;
    decoder.finish()?;
    Ok(output)
}

fn headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
    headers
}

fn status_trailers(status: &'static str) -> HeaderMap {
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static(status));
    trailers
}

#[test]
fn every_split_including_varint_and_envelope_preserves_message() {
    let payload = Bytes::from(vec![0x5a; 259]);
    let encoded = encode_message(
        GrpcMode::Tun,
        std::slice::from_ref(&payload),
        WireLimits::default(),
    )
    .unwrap();
    for split in 0..=encoded.len() {
        let mut decoder = MessageDecoder::new(GrpcMode::Tun, WireLimits::default()).unwrap();
        let mut output = Vec::new();
        drive(&mut decoder, &mut encoded.slice(..split), &mut output).unwrap();
        drive(&mut decoder, &mut encoded.slice(split..), &mut output).unwrap();
        decoder.finish().unwrap();
        assert_eq!(output.len(), 1, "split {split}");
        assert_eq!(
            output[0].data.as_slice(),
            std::slice::from_ref(&payload),
            "split {split}"
        );
    }
}

#[test]
fn owner_keeps_all_partial_states_between_single_byte_inputs() {
    let payload = Bytes::from(vec![0x73; 16_385]);
    let encoded = encode_message(
        GrpcMode::Tun,
        std::slice::from_ref(&payload),
        WireLimits::default(),
    )
    .unwrap();
    let mut decoder = MessageDecoder::new(GrpcMode::Tun, WireLimits::default()).unwrap();
    let mut output = Vec::new();
    for index in 0..encoded.len() {
        drive(&mut decoder, &mut encoded.slice(index..=index), &mut output).unwrap();
        assert!(decoder.buffered_data_bytes() <= payload.len());
        if index + 1 < encoded.len() {
            assert_eq!(output, [] as [crate::grpc_wire::decode::DecodedMessage; 0]);
            assert!(!decoder.at_message_boundary());
        }
    }
    assert!(decoder.at_message_boundary());
    decoder.finish().unwrap();
    assert_eq!(output[0].data, [payload]);
}

#[test]
fn coalesced_messages_leave_the_remainder_with_the_owner() {
    let mut joined = BytesMut::new();
    joined.extend_from_slice(&encode_chunk(b"one", WireLimits::default()).unwrap());
    joined.extend_from_slice(&encode_chunk(b"two", WireLimits::default()).unwrap());
    let mut input = joined.freeze();
    let second_length = encode_chunk(b"two", WireLimits::default()).unwrap().len();
    let mut decoder = MessageDecoder::new(GrpcMode::Tun, WireLimits::default()).unwrap();
    assert_eq!(
        decoder.decode(&mut input).unwrap(),
        DecodeStep::Message(DecodedMessage {
            data: vec![Bytes::from_static(b"one")]
        })
    );
    assert_eq!(input.len(), second_length);
    assert_eq!(
        decoder.decode(&mut input).unwrap(),
        DecodeStep::Message(DecodedMessage {
            data: vec![Bytes::from_static(b"two")]
        })
    );
    decoder.finish().unwrap();
}

#[test]
fn tun_uses_last_singular_value_including_empty() {
    let message = raw_message(b"\x0a\x03old\x10\x05\x0a\x03new");
    let output = decoded(GrpcMode::Tun, message).unwrap();
    assert_eq!(output[0].data, [Bytes::from_static(b"new")]);
    let output = decoded(GrpcMode::Tun, raw_message(b"\x0a\x03old\x0a\x00")).unwrap();
    assert_eq!(output[0].data, [Bytes::new()]);
}

#[test]
fn multi_retains_repeated_order_and_explicit_empty_fields() {
    let data = vec![
        Bytes::from_static(b"first"),
        Bytes::new(),
        Bytes::from_static(b"last"),
    ];
    let encoded = encode_message(GrpcMode::TunMulti, &data, WireLimits::default()).unwrap();
    let output = decoded(GrpcMode::TunMulti, encoded).unwrap();
    assert_eq!(output[0].data, data);
    let output = decoded(
        GrpcMode::TunMulti,
        raw_message(b"\x0a\x01a\x10\x01\x0a\x01b"),
    )
    .unwrap();
    assert_eq!(
        output[0].data,
        [Bytes::from_static(b"a"), Bytes::from_static(b"b")]
    );
}

#[test]
fn absent_and_explicit_empty_messages_have_protobuf_semantics() {
    assert_eq!(
        decoded(GrpcMode::Tun, raw_message(b"")).unwrap()[0].data,
        [Bytes::new()]
    );
    assert_eq!(
        decoded(GrpcMode::TunMulti, raw_message(b"")).unwrap()[0]
            .data, [] as [bytes::Bytes; 0]
    );
    assert_eq!(
        decoded(GrpcMode::TunMulti, raw_message(b"\x0a\x00")).unwrap()[0].data,
        [Bytes::new()]
    );
}

#[test]
fn all_unknown_wire_types_and_nested_groups_are_bounded_and_skipped() {
    let mut body = BytesMut::new();
    body.extend_from_slice(b"\x10\x96\x01\x19");
    body.extend_from_slice(&[9; 8]);
    body.extend_from_slice(b"\x22\x03xyz");
    body.extend_from_slice(b"\x2b\x0a\x01X\x33\x08\x05\x34\x2c");
    body.extend_from_slice(b"\x25");
    body.extend_from_slice(&[7; 4]);
    body.extend_from_slice(b"\x0a\x04data");
    let output = decoded(GrpcMode::Tun, raw_message(&body)).unwrap();
    assert_eq!(output[0].data, [Bytes::from_static(b"data")]);
}

#[test]
fn unknown_payload_is_discarded_without_assembly_storage() {
    let mut body = BytesMut::new();
    body.extend_from_slice(b"\x12\x80\x80\x08"); // field 2, 131072 bytes
    body.extend_from_slice(&vec![0; 131_072]);
    let encoded = raw_message(&body);
    let mut decoder = MessageDecoder::new(GrpcMode::Tun, WireLimits::default()).unwrap();
    let mut output = Vec::new();
    for start in (0..encoded.len()).step_by(512) {
        let end = (start + 512).min(encoded.len());
        drive(&mut decoder, &mut encoded.slice(start..end), &mut output).unwrap();
        assert_eq!(decoder.buffered_data_bytes(), 0);
    }
    decoder.finish().unwrap();
    assert_eq!(output[0].data, [Bytes::new()]);
}

#[test]
fn empty_messages_and_unknown_field_work_force_fairness_yields() {
    let limits = WireLimits {
        decode_quantum_items: 3,
        decode_quantum_bytes: 17,
        ..WireLimits::default()
    };
    let mut decoder = MessageDecoder::new(GrpcMode::Tun, limits).unwrap();
    let mut input = Bytes::from(vec![0; 5 * 100]);
    let mut output = Vec::new();
    assert!(drive(&mut decoder, &mut input, &mut output).unwrap() >= 33);
    assert_eq!(output.len(), 100);
    decoder.finish().unwrap();
}

#[test]
fn message_length_and_compression_are_checked_before_body_allocation() {
    for (flag, expected) in [
        (1, WireError::CompressionUnsupported),
        (2, WireError::InvalidCompressionFlag(2)),
    ] {
        let mut input = Bytes::from(vec![flag, 0, 0, 0, 0]);
        let mut decoder = MessageDecoder::new(GrpcMode::Tun, WireLimits::default()).unwrap();
        assert_eq!(decoder.decode(&mut input), Err(expected));
        assert_eq!(decoder.buffered_data_bytes(), 0);
    }
    let error = decoded(GrpcMode::Tun, Bytes::from_static(b"\x00\xff\xff\xff\xff")).unwrap_err();
    assert_eq!(
        error,
        WireError::MessageTooLarge {
            length: u64::from(u32::MAX),
            limit: 4 * 1024 * 1024
        }
    );
}

#[test]
fn known_and_unknown_field_lengths_obey_the_same_bound() {
    let limits = WireLimits {
        max_field_bytes: 2,
        ..WireLimits::default()
    };
    for tag in [0x0a, 0x12] {
        let mut decoder = MessageDecoder::new(GrpcMode::Tun, limits).unwrap();
        let mut input = raw_message(&[tag, 3, 1, 2, 3]);
        assert_eq!(
            decoder.decode(&mut input),
            Err(WireError::FieldTooLarge {
                length: 3,
                limit: 2
            })
        );
    }
}

#[test]
fn field_count_and_group_depth_are_explicit_resource_limits() {
    let limits = WireLimits {
        max_fields: 2,
        max_group_depth: 1,
        ..WireLimits::default()
    };
    let mut decoder = MessageDecoder::new(GrpcMode::Tun, limits).unwrap();
    assert_eq!(
        decoder.decode(&mut raw_message(b"\x10\x00\x10\x00\x10\x00")),
        Err(WireError::TooManyFields)
    );
    let mut decoder = MessageDecoder::new(GrpcMode::Tun, limits).unwrap();
    assert_eq!(
        decoder.decode(&mut raw_message(b"\x13\x1b\x1c\x14")),
        Err(WireError::TooManyGroups)
    );
}

#[test]
fn malformed_tags_wire_types_groups_and_lengths_are_rejected() {
    let cases: &[(&[u8], WireError)] = &[
        (b"\x00", WireError::InvalidTag),
        (b"\x16", WireError::InvalidWireType(6)),
        (b"\x17", WireError::InvalidWireType(7)),
        (b"\x08\x01", WireError::WrongDataWireType(0)),
        (b"\x14", WireError::MismatchedGroup),
        (b"\x13\x1c", WireError::MismatchedGroup),
        (b"\x13", WireError::ProtobufLengthMismatch),
        (b"\x0a\x02a", WireError::ProtobufLengthMismatch),
        (b"\x19abc", WireError::ProtobufLengthMismatch),
        (b"\x10\x80", WireError::ProtobufLengthMismatch),
        (b"\x80", WireError::ProtobufLengthMismatch),
    ];
    for (body, expected) in cases {
        assert_eq!(
            decoded(GrpcMode::Tun, raw_message(body)).unwrap_err(),
            *expected,
            "body {body:?}"
        );
    }
}

#[test]
fn varint_byte_count_and_uint64_high_bits_cannot_overflow() {
    let bad_tag = raw_message(b"\x80\x80\x80\x80\x80\x00");
    assert_eq!(
        decoded(GrpcMode::Tun, bad_tag),
        Err(WireError::VarintOverflow)
    );
    let bad_value = raw_message(b"\x10\x80\x80\x80\x80\x80\x80\x80\x80\x80\x02");
    assert_eq!(
        decoded(GrpcMode::Tun, bad_value),
        Err(WireError::VarintOverflow)
    );
    let valid_value = raw_message(b"\x10\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01");
    assert_eq!(
        decoded(GrpcMode::Tun, valid_value).unwrap()[0].data,
        [Bytes::new()]
    );
}

#[test]
fn every_truncated_prefix_is_typed_and_sticky() {
    let encoded = encode_chunk(b"abc", WireLimits::default()).unwrap();
    for cut in 1..encoded.len() {
        let mut decoder = MessageDecoder::new(GrpcMode::Tun, WireLimits::default()).unwrap();
        let mut output = Vec::new();
        drive(&mut decoder, &mut encoded.slice(..cut), &mut output).unwrap();
        assert_eq!(output, [] as [crate::grpc_wire::decode::DecodedMessage; 0]);
        let expected = if cut < 5 {
            WireError::TruncatedEnvelope { received: cut }
        } else {
            WireError::TruncatedMessage {
                remaining: encoded.len() - cut,
            }
        };
        assert_eq!(decoder.finish(), Err(expected.clone()), "cut {cut}");
        assert_eq!(
            decoder.decode(&mut encoded.slice(cut..)),
            Err(expected),
            "cut {cut}"
        );
    }
}

#[test]
fn valid_message_precedes_later_error_but_invalid_message_never_leaks_data() {
    let mut input = BytesMut::new();
    input.extend_from_slice(&encode_chunk(b"valid", WireLimits::default()).unwrap());
    input.extend_from_slice(b"\x01\x00\x00\x00\x00");
    let mut input = input.freeze();
    let mut decoder = MessageDecoder::new(GrpcMode::Tun, WireLimits::default()).unwrap();
    assert!(matches!(
        decoder.decode(&mut input).unwrap(),
        DecodeStep::Message(_)
    ));
    assert_eq!(
        decoder.decode(&mut input),
        Err(WireError::CompressionUnsupported)
    );
    assert_eq!(
        decoded(GrpcMode::Tun, raw_message(b"\x0a\x02ok\x12\x05x")),
        Err(WireError::ProtobufLengthMismatch)
    );
}

#[test]
fn encoder_accounts_for_protobuf_overhead_and_mode() {
    let limits = WireLimits {
        max_message_bytes: 5,
        max_field_bytes: 5,
        ..WireLimits::default()
    };
    assert_eq!(encode_chunk(b"abc", limits).unwrap().len(), 10);
    assert_eq!(
        encode_chunk(b"abcd", limits),
        Err(WireError::MessageTooLarge {
            length: 6,
            limit: 5
        })
    );
    assert_eq!(
        encode_message(GrpcMode::Tun, &[Bytes::new(), Bytes::new()], limits),
        Err(WireError::MultipleHunkFields)
    );
    assert_eq!(
        encode_message(GrpcMode::TunMulti, &[], limits).unwrap(),
        raw_message(b"")
    );
    assert_eq!(encode_chunk(b"", limits).unwrap(), raw_message(b"\x0a\x00"));
}

#[test]
fn normal_status_and_trailers_only_are_standard_success() {
    let mut state = ResponseState::new(GrpcMode::Tun, StatusPolicy::Strict);
    state.on_headers(StatusCode::OK, &headers(), false).unwrap();
    state.on_trailers(&status_trailers("0")).unwrap();
    assert_eq!(state.finish_normal(true), Ok(ResponseCompletion::GrpcOk));
    let mut only = headers();
    only.insert("grpc-status", HeaderValue::from_static("0"));
    let mut state = ResponseState::new(GrpcMode::TunMulti, StatusPolicy::Strict);
    state.on_headers(StatusCode::OK, &only, true).unwrap();
    assert_eq!(state.finish_normal(true), Ok(ResponseCompletion::GrpcOk));
}

#[test]
fn nonzero_status_preserves_code_and_tolerantly_decoded_message() {
    let mut state = ResponseState::new(GrpcMode::Tun, StatusPolicy::Strict);
    state.on_headers(StatusCode::OK, &headers(), false).unwrap();
    let mut trailers = status_trailers("13");
    trailers.insert("grpc-message", HeaderValue::from_static("bad%20data%ZZ%ff"));
    state.on_trailers(&trailers).unwrap();
    assert_eq!(
        state.finish_normal(true),
        Err(ResponseError::GrpcStatus {
            code: 13,
            message: Some("bad data%ZZ\u{fffd}".into())
        })
    );
}

#[test]
fn legacy_is_explicit_tun_only_and_reports_missing_status_separately() {
    for (mode, policy, expected) in [
        (
            GrpcMode::Tun,
            StatusPolicy::Strict,
            Err(ResponseError::MissingGrpcStatus),
        ),
        (
            GrpcMode::TunMulti,
            StatusPolicy::TunLegacyMissingStatus,
            Err(ResponseError::MissingGrpcStatus),
        ),
        (
            GrpcMode::Tun,
            StatusPolicy::TunLegacyMissingStatus,
            Ok(ResponseCompletion::LegacyMissingStatus),
        ),
    ] {
        let mut state = ResponseState::new(mode, policy);
        state.on_headers(StatusCode::OK, &headers(), false).unwrap();
        assert_eq!(state.finish_normal(true), expected);
    }
    assert_eq!(StatusPolicy::default(), StatusPolicy::Strict);
}

#[test]
fn legacy_never_erases_reset_truncation_transport_or_prior_failure() {
    for error in [
        ResponseError::H2Reset(8),
        ResponseError::Transport(io::ErrorKind::ConnectionReset),
        ResponseError::Wire(WireError::TruncatedEnvelope { received: 3 }),
        ResponseError::RpcDeadline,
        ResponseError::Cancelled,
    ] {
        let mut state = ResponseState::new(GrpcMode::Tun, StatusPolicy::TunLegacyMissingStatus);
        state.on_headers(StatusCode::OK, &headers(), false).unwrap();
        state.record_failure(error.clone());
        state.record_failure(ResponseError::Cancelled);
        assert_eq!(state.finish_normal(true), Err(error));
    }
    let mut state = ResponseState::new(GrpcMode::Tun, StatusPolicy::TunLegacyMissingStatus);
    state.on_headers(StatusCode::OK, &headers(), false).unwrap();
    assert_eq!(
        state.finish_normal(false),
        Err(ResponseError::IncompleteMessages)
    );
    assert_eq!(
        state.finish_normal(true),
        Err(ResponseError::IncompleteMessages)
    );
}

#[test]
fn status_decimal_format_duplicate_and_conflict_are_strict() {
    for code in ["", "00", "-1", " 0", "0,0", "4294967296", "1.0"] {
        let mut state = ResponseState::new(GrpcMode::Tun, StatusPolicy::TunLegacyMissingStatus);
        state.on_headers(StatusCode::OK, &headers(), false).unwrap();
        assert_eq!(
            state.on_trailers(&status_trailers(code)),
            Err(ResponseError::MalformedGrpcStatus)
        );
        assert_eq!(
            state.finish_normal(true),
            Err(ResponseError::MalformedGrpcStatus)
        );
    }
    for (second, expected) in [
        ("0", ResponseError::DuplicateGrpcStatus),
        (
            "1",
            ResponseError::ConflictingGrpcStatus {
                first: 0,
                second: 1,
            },
        ),
    ] {
        let mut trailers = status_trailers("0");
        trailers.append("grpc-status", HeaderValue::from_static(second));
        let mut state = ResponseState::new(GrpcMode::Tun, StatusPolicy::Strict);
        state.on_headers(StatusCode::OK, &headers(), false).unwrap();
        assert_eq!(state.on_trailers(&trailers), Err(expected));
    }
}

#[test]
fn nonterminal_headers_cannot_claim_final_status() {
    let mut initial = headers();
    initial.insert("grpc-status", HeaderValue::from_static("0"));
    let mut state = ResponseState::new(GrpcMode::Tun, StatusPolicy::Strict);
    assert_eq!(
        state.on_headers(StatusCode::OK, &initial, false),
        Err(ResponseError::StatusBeforeEndStream)
    );
    assert_eq!(
        state.finish_normal(true),
        Err(ResponseError::StatusBeforeEndStream)
    );
}

#[test]
fn http_and_selected_encoding_errors_are_not_legacy_eof() {
    let mut state = ResponseState::new(GrpcMode::Tun, StatusPolicy::TunLegacyMissingStatus);
    assert_eq!(
        state.on_headers(StatusCode::NOT_FOUND, &headers(), false),
        Err(ResponseError::HttpStatus(404))
    );
    assert_eq!(
        state.finish_normal(true),
        Err(ResponseError::HttpStatus(404))
    );
    for invalid in [
        "application/grpc-web",
        "application/grpc+json",
        "application/grpcx",
        "text/plain",
    ] {
        let mut initial = headers();
        initial.insert(CONTENT_TYPE, HeaderValue::from_static(invalid));
        assert_eq!(
            validate_grpc_headers(&initial),
            Err(ResponseError::InvalidContentType)
        );
    }
    let mut initial = headers();
    initial.insert("grpc-encoding", HeaderValue::from_static("gzip"));
    assert_eq!(
        validate_grpc_headers(&initial),
        Err(ResponseError::UnsupportedEncoding)
    );
    initial.insert("grpc-encoding", HeaderValue::from_static("identity"));
    initial.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("Application/GRPC+Proto; charset=utf-8"),
    );
    validate_grpc_headers(&initial).unwrap();
}

#[test]
fn metadata_bound_is_checked_and_unsupported_rich_status_is_explicit() {
    let mut initial = headers();
    initial.insert(
        "x-large",
        HeaderValue::from_bytes(&vec![b'x'; 8192]).unwrap(),
    );
    assert_eq!(
        validate_grpc_headers(&initial),
        Err(ResponseError::MetadataTooLarge)
    );
    let mut state = ResponseState::new(GrpcMode::Tun, StatusPolicy::Strict);
    state.on_headers(StatusCode::OK, &headers(), false).unwrap();
    let mut trailers = status_trailers("13");
    trailers.insert("grpc-status-details-bin", HeaderValue::from_static(""));
    assert_eq!(
        state.on_trailers(&trailers),
        Err(ResponseError::UnsupportedStatusDetails)
    );
}

#[test]
fn timeout_uses_at_most_eight_digits_and_never_rounds_down() {
    for duration in [
        Duration::from_nanos(1),
        Duration::from_nanos(99_999_999),
        Duration::from_millis(100),
        Duration::from_nanos(100_000_001),
        Duration::from_hours(8_760),
    ] {
        let encoded = encode_timeout(duration).unwrap();
        assert!(encoded.len() <= 9);
        assert!(decode_timeout(encoded.as_bytes()).unwrap() >= duration);
    }
    assert_eq!(
        encode_timeout(Duration::from_nanos(100_000_001)).unwrap(),
        "100001u"
    );
    assert_eq!(
        decode_timeout(b"99999999H").unwrap(),
        Duration::from_hours(99_999_999)
    );
    assert_eq!(encode_timeout(Duration::MAX), Err(TimeoutError::TooLarge));
    assert_eq!(encode_timeout(Duration::ZERO), Err(TimeoutError::Zero));
}

#[test]
fn timeout_rejects_overlong_unknown_signed_and_zero_forms() {
    for invalid in [
        b"".as_slice(),
        b"1",
        b"123456789n",
        b"1h",
        b"1s",
        b"-1S",
        b"+1S",
        b"1.0S",
        b" 1S",
    ] {
        assert_eq!(
            decode_timeout(invalid),
            Err(TimeoutError::InvalidFormat),
            "{invalid:?}"
        );
    }
    assert_eq!(decode_timeout(b"0n"), Err(TimeoutError::Zero));
    assert_eq!(
        decode_timeout(b"00000001n").unwrap(),
        Duration::from_nanos(1)
    );
}
