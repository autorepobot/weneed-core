// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[tokio::test]
async fn non_zero_chunk_without_crlf_delimiter_is_rejected() {
    let bad_wires: &[&[u8]] = &[
        b"5\r\nhello",
        b"5\r\nhello0\r\n\r\n",
        b"2\r\nhi\r\n3\r\nabc2\r\nde\r\n0\r\n\r\n",
    ];
    for wire in bad_wires {
        let result = read_http1_body(&mut &**wire, &[], H1BodyFraming::Chunked).await;
        assert!(
            result.is_err(),
            "non-zero chunk missing CRLF delimiter must fail chunked decode"
        );
    }
}

#[tokio::test]
async fn well_formed_chunked_and_baseline_rejections_stay_stable() {
    let valid_pairs: &[(&[u8], &[u8])] = &[
        (b"5\r\nhello\r\n0\r\n\r\n", b"hello"),
        (b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n", b"hello world"),
        (
            b"A\r\n0123456789\r\n005\r\nhello\r\n0\r\n\r\n",
            b"0123456789hello",
        ),
        (
            b"3;foo=\"a;b\" \r\nabc\r\n0;end=1\r\nX-Trail: ok\r\n\r\n",
            b"abc",
        ),
        (b"0\r\n\r\n", b""),
    ];
    for (wire, expected) in valid_pairs {
        let result = read_http1_body(&mut &**wire, &[], H1BodyFraming::Chunked).await;
        assert!(
            result.is_ok(),
            "valid complete chunked body must still decode"
        );
        assert_eq!(result.expect("complete body").as_slice(), *expected);
    }
    let bad_wires: &[&[u8]] = &[
        b"",
        b"0\r\n",
        b"1\r\n",
        b"2\r\na",
        b"+1\r\na\r\n0\r\n\r\n",
        b"zz\r\nabc\r\n0\r\n\r\n",
        b"-1\r\nabc\r\n0\r\n\r\n",
        b"\xff\r\n0\r\n\r\n",
        b"ffffffffffffffffffff\r\n",
        b"3\r\nabc\r\nnot-hex\r\n0\r\n\r\n",
    ];
    for wire in bad_wires {
        let result = read_http1_body(&mut &**wire, &[], H1BodyFraming::Chunked).await;
        assert!(
            result.is_err(),
            "baseline malformed chunk header must remain rejected"
        );
    }
}

#[tokio::test]
async fn chunked_response_limit_depends_on_decoded_bytes_only() {
    let mut wire = format!("{MAX_PROXY_BODY_BYTES:x}\r\n").into_bytes();
    wire.resize(wire.len() + MAX_PROXY_BODY_BYTES, b'x');
    wire.extend_from_slice(b"\r\n0\r\nX-Test: yes\r\n\r\n");
    for split in [17, 0, 1, 2048, 4095] {
        let (initial, mut rest) = wire.split_at(split);
        let result = read_http1_body(&mut rest, initial, H1BodyFraming::Chunked).await;
        let body = result.unwrap_or_else(|err| panic!("initial {split}: {err}"));
        assert_eq!(body.len(), MAX_PROXY_BODY_BYTES);
        assert!(body.iter().all(|b| *b == b'x'));
    }
}

#[tokio::test]
async fn chunked_response_metadata_and_trailers_are_bounded() {
    let mut header = b"1;name=".to_vec();
    header.resize(MAX_PROXY_HEAD_BYTES + 1, b'x');
    header.extend_from_slice(b"\r\ny\r\n0\r\n\r\n");
    assert!(
        read_http1_body(&mut header.as_slice(), &[], H1BodyFraming::Chunked)
            .await
            .is_err()
    );
    let bad = b"1\r\na\r\n0\r\nBadField\r\n\r\n";
    assert!(
        read_http1_body(&mut bad.as_slice(), &[], H1BodyFraming::Chunked)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn complete_chunked_response_does_not_wait_for_connection_close() {
    let (mut writer, mut reader) = tokio::io::duplex(16);
    let exchange = async {
        let send = async {
            for &byte in b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;x=y\r\nabc\r\n0\r\nX-End: yes\r\n\r\n" {
                writer.write_all(&[byte]).await.expect("write split response");
            }
        };
        let ((), response) = tokio::join!(send, read_http1_response(&mut reader, false));
        let response = response.expect("complete segmented response");
        assert_eq!(response.body.as_ref(), b"abc");
        assert!(!response.headers.contains_key("transfer-encoding"));
        drop(writer);
    };
    tokio::time::timeout(Duration::from_secs(15), exchange)
        .await
        .expect("terminal trailer ends the message");
}

#[tokio::test]
async fn decoded_limit_and_metadata_budget_are_independent() {
    let mut too_many_lines = b"1\r\nx\r\n".repeat(MAX_PROXY_HEAD_BYTES / 5 + 1);
    too_many_lines.extend_from_slice(b"0\r\n\r\n");
    let err = read_http1_body(&mut too_many_lines.as_slice(), &[], H1BodyFraming::Chunked)
        .await
        .expect_err("excess framing");
    assert!(err.to_string().contains("chunk metadata"));
    let full = format!("{MAX_PROXY_BODY_BYTES:x}\r\n");
    let mut bytes = full.into_bytes();
    bytes.resize(bytes.len() + MAX_PROXY_BODY_BYTES, b'x');
    bytes.extend_from_slice(b"\r\n1\r\ny\r\n0\r\n\r\n");
    assert!(
        read_http1_body(&mut bytes.as_slice(), &[], H1BodyFraming::Chunked)
            .await
            .is_err()
    );

    for wire in [
        b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort".as_slice(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 4194305\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-T: yes\r\n",
    ] {
        assert!(read_http1_response(&mut &*wire, false).await.is_err());
    }
}

#[tokio::test]
async fn advertised_lengths_are_width_independent_but_real_bodies_remain_capped() {
    for size in ["4294967295", "4294967296", "18446744073709551616"] {
        for (status, is_head) in [(200, true), (304, false)] {
            let data = format!("HTTP/1.1 {status} OK\r\nContent-Length: {size}\r\n\r\n");
            let response = read_http1_response(&mut data.as_bytes(), is_head)
                .await
                .expect("metadata length");
            assert_eq!(response.body.len(), 0);
            assert_eq!(
                response.headers.get("content-length").expect("length"),
                size
            );
        }
        let data = format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\n\r\n");
        let err = read_http1_response(&mut data.as_bytes(), false)
            .await
            .err()
            .expect("real body limit");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}

#[tokio::test]
async fn upstream_chunk_extensions_distinguish_bws_from_size_whitespace() {
    for line in ["1", "1 ;name=value", "1;\tname=value"] {
        let data = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{line}\r\nx\r\n0\r\n\r\n"
        );
        let response = read_http1_response(&mut data.as_bytes(), false)
            .await
            .expect("valid chunk");
        assert_eq!(response.body.as_ref(), b"x");
    }
    for line in [" 1", "1 ", "1\t", "\t1", "1;=x"] {
        let data = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{line}\r\nx\r\n0\r\n\r\n"
        );
        assert!(
            read_http1_response(&mut data.as_bytes(), false)
                .await
                .is_err(),
            "{line:?}"
        );
    }
}
