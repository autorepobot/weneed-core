// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[test]
fn metadata_lengths_are_decimal_and_do_not_require_native_width() {
    let limits = H1CodecLimits::default();
    for (method, status) in [("HEAD", 200), ("GET", 304)] {
        for length in ["4294967295", "4294967296", "18446744073709551616", "000001"] {
            let wire = format!("HTTP/1.1 {status} OK\r\nContent-Length: {length}\r\n\r\n");
            let H1HeadDecode::Complete { head, consumed } =
                decode_h1_response_head(wire.as_bytes(), method, limits).expect("valid metadata")
            else {
                panic!("incomplete {method} {status} head");
            };
            assert_eq!(head.framing(), H1BodyFraming::None);
            assert_eq!(consumed, wire.len());
            assert_eq!(head.headers()[0].value(), length.as_bytes());
        }
        for invalid in ["", "+1", "-1", "1 2", "3, 3", "4294967296a"] {
            let wire = format!("HTTP/1.1 {status} OK\r\nContent-Length: {invalid}\r\n\r\n");
            assert_eq!(
                decode_h1_response_head(wire.as_bytes(), method, limits),
                Err(H1CodecError::InvalidContentLength)
            );
        }
        for conflict in ["Content-Length: 0", "Transfer-Encoding: chunked"] {
            let wire =
                format!("HTTP/1.1 {status} OK\r\nContent-Length: 4294967296\r\n{conflict}\r\n\r\n");
            assert!(decode_h1_response_head(wire.as_bytes(), method, limits).is_err());
        }
    }
}

#[test]
fn entity_body_lengths_remain_bounded_on_all_targets() {
    let limits = H1CodecLimits::default();
    for length in ["4294967296", "18446744073709551616"] {
        let request = format!("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: {length}\r\n\r\n");
        let response = format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n");
        assert!(decode_h1_request_head(request.as_bytes(), limits).is_err());
        assert!(decode_h1_response_head(response.as_bytes(), "GET", limits).is_err());
    }
}

#[test]
fn chunk_bws_is_only_accepted_at_extension_boundaries() {
    for size in [
        b"1".as_slice(),
        b"1 ;name=value",
        b"1;\tname=value",
        b"1\t; \tfoo\t= \t\"a;\\\"b\"\t; flag",
        b"1;foo=\"\"",
        b"1;v=\"a\tb\"",
        b"1;v=\"\x80\\\xff\"",
    ] {
        let wire = [size, b"\r\nx\r\n0;\tend=1\r\n\r\n"].concat();
        let mut decoder = H1ChunkDecoder::new(H1CodecLimits::default());
        let mut output = Vec::new();
        for part in wire.chunks(1) {
            decoder
                .decode(part, &mut output)
                .expect("fragmented chunk extension");
        }
        decoder.finish_eof().expect("complete chunked message");
        assert_eq!(output, b"x");
    }
}

#[test]
fn reject_whitespace_in_bare_sizes_and_malformed_extensions() {
    for line in [
        b" 1".as_slice(),
        b"\t1",
        b"1 ",
        b"1\t",
        b" 0",
        b"0 ",
        b" 1;x=y",
        b"1;",
        b"1; \t",
        b"1;;x",
        b"1;=x",
        b"1;x=",
        b"1;x=y z",
        b"1;x=\"open",
        b"1;x=\"bad\\",
        b"1;x=\"bad\x00\"",
        b"1;x=\"y\"z",
        b"1;x=\"bad\\\x7f\"",
        b"1;x=\xff",
        b"1;bad\x01name",
    ] {
        let mut decoder = H1ChunkDecoder::new(H1CodecLimits::default());
        let wire = [line, b"\r\n"].concat();
        assert_eq!(
            decoder.decode(&wire, &mut Vec::new()),
            Err(H1CodecError::InvalidChunkSize),
            "{line:?}"
        );
    }
}
