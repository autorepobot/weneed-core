// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[test]
fn identical_content_length_values_are_accepted() {
    let mut list_headers = HeaderMap::new();
    list_headers.append(CONTENT_LENGTH, HeaderValue::from_static("42, 42"));
    assert_eq!(
        parse_anti_smuggling_framing(&list_headers, true, true),
        Ok(HttpBodyFraming::ContentLength(42)),
        "identical Content-Length list must be processed with single value"
    );

    let mut dup_headers = HeaderMap::new();
    dup_headers.append(CONTENT_LENGTH, HeaderValue::from_static("42"));
    dup_headers.append(CONTENT_LENGTH, HeaderValue::from_static("42"));
    assert_eq!(
        parse_anti_smuggling_framing(&dup_headers, false, false),
        Ok(HttpBodyFraming::ContentLength(42)),
        "repeated identical Content-Length fields must be processed with single value"
    );

    let mut ows_headers = HeaderMap::new();
    ows_headers.append(CONTENT_LENGTH, HeaderValue::from_static("42 , , 42"));
    assert_eq!(
        parse_anti_smuggling_framing(&ows_headers, true, false),
        Ok(HttpBodyFraming::ContentLength(42)),
        "OWS and ignored empty list elements must parse to identical Content-Length"
    );
}

#[test]
fn differing_or_malformed_content_length_values_stay_rejected() {
    for raw in [
        "42, 43",
        "42, abc",
        "",
        "   ",
        "+42, 42",
        "18446744073709551616",
        "42, -1",
    ] {
        let mut map = HeaderMap::new();
        map.append(
            CONTENT_LENGTH,
            HeaderValue::from_str(raw).expect("header value bytes valid"),
        );
        assert!(
            parse_anti_smuggling_framing(&map, true, true).is_err(),
            "invalid CL value must stay rejected: {raw}"
        );
    }

    let mut diff_headers = HeaderMap::new();
    diff_headers.append(CONTENT_LENGTH, HeaderValue::from_static("1"));
    diff_headers.append(CONTENT_LENGTH, HeaderValue::from_static("2"));
    assert!(parse_anti_smuggling_framing(&diff_headers, true, true).is_err());

    let mut te_cl_headers = HeaderMap::new();
    te_cl_headers.append(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
    te_cl_headers.append(CONTENT_LENGTH, HeaderValue::from_static("42"));
    assert!(parse_anti_smuggling_framing(&te_cl_headers, true, true).is_err());

    let mut plain_headers = HeaderMap::new();
    plain_headers.append(CONTENT_LENGTH, HeaderValue::from_static("42"));
    assert_eq!(
        parse_anti_smuggling_framing(&plain_headers, true, true),
        Ok(HttpBodyFraming::ContentLength(42))
    );
}
