// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

fn header(name: &str, value: &[u8]) -> H1Header {
    H1Header::new(name, value).unwrap()
}

fn complete_request(input: &[u8]) -> H1RequestHead {
    match decode_h1_request_head(input, H1CodecLimits::default()).unwrap() {
        H1HeadDecode::Incomplete => panic!("request unexpectedly incomplete"),
        H1HeadDecode::Complete { head, .. } => head,
    }
}

fn complete_response(input: &[u8], method: &str) -> H1ResponseHead {
    match decode_h1_response_head(input, method, H1CodecLimits::default()).unwrap() {
        H1HeadDecode::Incomplete => panic!("response unexpectedly incomplete"),
        H1HeadDecode::Complete { head, .. } => head,
    }
}

#[test]
fn request_head_is_incremental_and_preserves_header_case_and_order() {
    let wire = b"POST /x/7 HTTP/1.1\r\nhOsT: example.test\r\nX-First: one\r\nx-second: two\r\nContent-Length: 3\r\n\r\nabcnext";
    for split in 0..wire.len() - b"abcnext".len() {
        if split
            < wire
                .windows(4)
                .position(|part| part == b"\r\n\r\n")
                .unwrap()
                + 4
        {
            assert_eq!(
                decode_h1_request_head(&wire[..split], H1CodecLimits::default()).unwrap(),
                H1HeadDecode::Incomplete
            );
        }
    }
    let H1HeadDecode::Complete { head, consumed } =
        decode_h1_request_head(wire, H1CodecLimits::default()).unwrap()
    else {
        panic!("complete request was not decoded");
    };
    assert_eq!(head.method(), "POST");
    assert_eq!(head.target(), "/x/7");
    assert_eq!(head.framing(), H1BodyFraming::ContentLength(3));
    assert!(head.keep_alive());
    assert_eq!(head.headers()[0].name(), "hOsT");
    assert_eq!(head.headers()[1].name(), "X-First");
    assert_eq!(head.headers()[2].name(), "x-second");
    assert_eq!(&wire[consumed..], b"abcnext");
}

#[test]
fn request_rejects_repeated_or_conflicting_length_and_missing_host() {
    let repeated =
        b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n";
    assert_eq!(
        decode_h1_request_head(repeated, H1CodecLimits::default()),
        Err(H1CodecError::RepeatedContentLength)
    );
    let conflicting =
        b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert_eq!(
        decode_h1_request_head(conflicting, H1CodecLimits::default()),
        Err(H1CodecError::ConflictingBodyFraming)
    );
    assert_eq!(
        decode_h1_request_head(b"GET / HTTP/1.1\r\n\r\n", H1CodecLimits::default()),
        Err(H1CodecError::MissingHost)
    );
}

#[test]
fn request_rejects_obs_fold_bare_lf_upgrade_and_unknown_transfer_coding() {
    let folded = b"GET / HTTP/1.1\r\nHost: x\r\n folded\r\n\r\n";
    assert_eq!(
        decode_h1_request_head(folded, H1CodecLimits::default()),
        Err(H1CodecError::ObsoleteLineFolding)
    );
    let bare_lf = b"GET / HTTP/1.1\nHost: x\r\n\r\n";
    assert_eq!(
        decode_h1_request_head(bare_lf, H1CodecLimits::default()),
        Err(H1CodecError::InvalidLineEnding)
    );
    let upgrade = b"GET / HTTP/1.1\r\nHost: x\r\nConnection: upgrade\r\nUpgrade: h2c\r\n\r\n";
    assert_eq!(
        decode_h1_request_head(upgrade, H1CodecLimits::default()),
        Err(H1CodecError::UnsupportedUpgrade)
    );
    let gzip = b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\n\r\n";
    assert_eq!(
        decode_h1_request_head(gzip, H1CodecLimits::default()),
        Err(H1CodecError::UnsupportedTransferEncoding)
    );
    let chunked_h10 = b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert_eq!(
        decode_h1_request_head(chunked_h10, H1CodecLimits::default()),
        Err(H1CodecError::UnsupportedTransferEncoding)
    );
    let invalid_host = b"GET / HTTP/1.1\r\nHost: user@example.test\r\n\r\n";
    assert_eq!(
        decode_h1_request_head(invalid_host, H1CodecLimits::default()),
        Err(H1CodecError::InvalidHost)
    );
}

#[test]
fn keep_alive_rules_cover_http_10_http_11_and_close_delimited_response() {
    assert!(complete_request(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").keep_alive());
    assert!(
        !complete_request(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .keep_alive()
    );
    assert!(complete_request(b"GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n").keep_alive());
    let response = complete_response(b"HTTP/1.1 200 OK\r\nX-Test: yes\r\n\r\n", "GET");
    assert_eq!(response.framing(), H1BodyFraming::CloseDelimited);
    assert!(!response.keep_alive());
}

#[test]
fn response_no_body_rules_override_advertised_length() {
    let head = complete_response(
        b"HTTP/1.1 204 No Content\r\nContent-Length: 99\r\n\r\n",
        "POST",
    );
    assert_eq!(head.framing(), H1BodyFraming::None);
    let head = complete_response(b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n", "HEAD");
    assert_eq!(head.framing(), H1BodyFraming::None);
}

#[test]
fn request_serializer_has_stable_order_defaults_and_authoritative_length() {
    let headers = [
        header("X-First", b"one"),
        header("x-second", b"two"),
        header("Content-Length", b"3"),
    ];
    let encoded = encode_h1_request(
        H1RequestToEncode::new("POST", "/upload?q=1", "example.test:443", &headers, b"abc"),
        H1CodecLimits::default(),
    )
    .unwrap();
    assert_eq!(
        encoded.bytes(),
        b"POST /upload?q=1 HTTP/1.1\r\nHost: example.test:443\r\nX-First: one\r\nx-second: two\r\nUser-Agent: Go-http-client/1.1\r\nAccept-Encoding: gzip\r\nContent-Length: 3\r\n\r\nabc"
    );
    assert!(!encoded.connection_close());
}

#[test]
fn explicit_empty_user_agent_suppresses_header_and_default_injection() {
    let headers = [header("X-First", b"one"), header("User-Agent", b"")];
    let encoded = encode_h1_request(
        H1RequestToEncode::new("POST", "/upload", "example.test:443", &headers, b"abc"),
        H1CodecLimits::default(),
    )
    .unwrap();
    assert_eq!(
        encoded.bytes(),
        b"POST /upload HTTP/1.1\r\nHost: example.test:443\r\nX-First: one\r\nAccept-Encoding: gzip\r\nContent-Length: 3\r\n\r\nabc"
    );
    #[cfg(feature = "transport-xhttp")]
    {
        let head = encode_h1_streaming_request_head(
            H1RequestToEncode::new("POST", "/stream", "example.test:443", &headers, &[]),
            H1CodecLimits::default(),
        )
        .unwrap();
        assert!(!head.windows(b"User-Agent".len()).any(|w| w.eq_ignore_ascii_case(b"user-agent")));
    }
}

#[test]
fn request_serializer_rejects_mismatch_and_preserves_close_intent() {
    let mismatch = [header("Content-Length", b"4")];
    assert_eq!(
        encode_h1_request(
            H1RequestToEncode::new("POST", "/", "x", &mismatch, b"abc"),
            H1CodecLimits::default(),
        ),
        Err(H1CodecError::BodyLengthMismatch)
    );
    let close = [header("Connection", b"keep-alive, close")];
    let encoded = encode_h1_request(
        H1RequestToEncode::new("GET", "/", "x", &close, b""),
        H1CodecLimits::default(),
    )
    .unwrap();
    assert!(encoded.connection_close());
}

#[test]
fn response_serializer_is_finite_and_rejects_caller_framing() {
    let headers = [header("X-Custom-Header", b"7")];
    let encoded = encode_h1_response(
        H1ResponseToEncode::new(200, &headers, b"ok", true),
        H1CodecLimits::default(),
    )
    .unwrap();
    assert_eq!(
        encoded,
        b"HTTP/1.1 200 OK\r\nX-Custom-Header: 7\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok"
    );
    assert_eq!(
        encode_h1_response(
            H1ResponseToEncode::new(200, &[header("Content-Length", b"0")], b"", false),
            H1CodecLimits::default(),
        ),
        Err(H1CodecError::RepeatedContentLength)
    );
}

#[test]
fn streaming_response_serializer_owns_chunked_framing() {
    let headers = [header("X-Stream-Header", b"1")];
    let encoded = encode_h1_streaming_response_head(
        H1StreamingResponseToEncode::new(200, &headers, true),
        H1CodecLimits::default(),
    )
    .unwrap();
    assert_eq!(
        encoded,
        b"HTTP/1.1 200 OK\r\nX-Stream-Header: 1\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n"
    );
    assert_eq!(
        encode_h1_streaming_response_head(
            H1StreamingResponseToEncode::new(
                200,
                &[header("Transfer-Encoding", b"chunked")],
                true,
            ),
            H1CodecLimits::default(),
        ),
        Err(H1CodecError::UnsupportedTransferEncoding)
    );
    assert_eq!(
        encode_h1_streaming_response_head(
            H1StreamingResponseToEncode::new(204, &[], true),
            H1CodecLimits::default(),
        ),
        Err(H1CodecError::BodyLengthMismatch)
    );
}

#[test]
fn chunked_decoder_handles_every_single_byte_fragment_and_trailers() {
    let wire = b"4;foo=bar\r\nWiki\r\n5\r\npedia\r\n0\r\nX-End: yes\r\n\r\nNEXT";
    let mut decoder = H1ChunkDecoder::new(H1CodecLimits::default());
    let mut output = Vec::new();
    let mut consumed = 0_usize;
    while consumed < wire.len() && !decoder.is_complete() {
        let progress = decoder
            .decode(&wire[consumed..=consumed], &mut output)
            .unwrap();
        assert_eq!(progress.consumed(), 1);
        consumed += 1;
    }
    assert!(decoder.is_complete());
    assert_eq!(output, b"Wikipedia");
    assert_eq!(decoder.trailers(), &[header("X-End", b"yes")]);
    assert_eq!(&wire[consumed..], b"NEXT");
    assert_eq!(decoder.finish_eof(), Ok(()));
}

#[test]
fn chunked_decoder_preserves_unread_bytes_in_one_input() {
    let wire = b"1\r\na\r\n0\r\n\r\nHTTP/1.1";
    let mut decoder = H1ChunkDecoder::new(H1CodecLimits::default());
    let mut output = Vec::new();
    let progress = decoder.decode(wire, &mut output).unwrap();
    assert!(progress.is_complete());
    assert_eq!(output, b"a");
    assert_eq!(&wire[progress.consumed()..], b"HTTP/1.1");
}

#[test]
fn chunked_decoder_rejects_early_eof_bad_terminator_and_limits() {
    let mut decoder = H1ChunkDecoder::new(H1CodecLimits::default());
    let mut output = Vec::new();
    decoder.decode(b"3\r\nab", &mut output).unwrap();
    assert_eq!(decoder.finish_eof(), Err(H1CodecError::UnexpectedEof));

    let mut decoder = H1ChunkDecoder::new(H1CodecLimits::default());
    assert_eq!(
        decoder.decode(b"1\r\naX", &mut Vec::new()),
        Err(H1CodecError::InvalidChunkTerminator)
    );

    let limits = H1CodecLimits::new(1024, 16, 2, 16, 32, 4).unwrap();
    let mut decoder = H1ChunkDecoder::new(limits);
    assert_eq!(
        decoder.decode(b"3\r\nabc\r\n0\r\n\r\n", &mut Vec::new()),
        Err(H1CodecError::BodyTooLarge)
    );
}

#[test]
fn streaming_chunk_decoder_keeps_per_chunk_limits_without_total_cap() {
    let limits = H1CodecLimits::new(1024, 8, 3, 32, 64, 4).unwrap();
    let mut finite = H1ChunkDecoder::new(limits);
    let mut output = Vec::new();
    assert_eq!(
        finite.decode(b"3\r\nabc\r\n1\r\nd\r\n0\r\n\r\n", &mut output),
        Err(H1CodecError::BodyTooLarge)
    );

    let mut streaming = H1ChunkDecoder::new_streaming(limits);
    let mut output = Vec::new();
    let progress = streaming
        .decode(b"3\r\nabc\r\n1\r\nd\r\n0\r\n\r\n", &mut output)
        .unwrap();
    assert!(progress.is_complete());
    assert_eq!(output, b"abcd");
    assert_eq!(streaming.decoded_bytes(), 4);
}

#[test]
fn explicit_limits_fail_typed_and_head_limit_is_enforced_incrementally() {
    assert_eq!(
        H1CodecLimits::new(0, 1, 1, 1, 1, 1),
        Err(H1CodecLimitsError::ZeroHeadBytes)
    );
    let limits = H1CodecLimits::new(8, 4, 4, 4, 4, 4).unwrap();
    assert_eq!(
        decode_h1_request_head(b"GET / HTTP/1.1", limits),
        Err(H1CodecError::HeadTooLarge)
    );

    let limits = H1CodecLimits::new(1024, 1, 16, 16, 16, 1).unwrap();
    let fields = [header("X-One", b"1"), header("X-Two", b"2")];
    assert_eq!(
        encode_h1_request(
            H1RequestToEncode::new("GET", "/", "x", &fields, b""),
            limits
        ),
        Err(H1CodecError::TooManyHeaders)
    );
}
