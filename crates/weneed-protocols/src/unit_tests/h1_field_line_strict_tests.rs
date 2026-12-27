// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[test]
fn malformed_field_lines_are_rejected() {
    let bad_inputs: &[&[u8]] = &[
        b"POST /v1/node_a HTTP/1.1\r\nContent-Length : 5",
        b"POST /v1/node_a HTTP/1.1\r\n Content-Length: 5",
        b"POST /v1/node_a HTTP/1.1\r\nBad Header: 1",
        b"POST /v1/node_a HTTP/1.1\r\nNoColonHeaderLine",
        b"POST /v1/node_a HTTP/1.1\r\nX-Note: a\rb",
    ];
    for wire in bad_inputs {
        let result = parse_h1_request_head(wire);
        assert!(
            result.is_err(),
            "malformed field line must be rejected by realm h1 parser"
        );
    }
}

#[test]
fn valid_heads_and_baseline_rejections_stay_stable() {
    let valid_cases: &[(&[u8], &str, &str, bool)] = &[
            (b"POST /v1/node_a HTTP/1.1\r\nHost: example.test\r\nContent-Length: 4", "POST", "/v1/node_a", true),
            (b"GET /v1/node_b HTTP/1.0\r\nHost: example.test:8080", "GET", "/v1/node_b", false),
            (b"GET /v1/node_c HTTP/1.1", "GET", "/v1/node_c", true),
            (b"POST /v1/node_d HTTP/1.1\r\nX-Tag: one\r\nX-Tag: two\r\nX-Tab: a\tb\r\nContent-Length: 0", "POST", "/v1/node_d", true),
        ];
    for (wire, want_method, want_target, want_h11) in valid_cases {
        let result = parse_h1_request_head(wire);
        assert!(result.is_ok(), "valid HTTP/1 request head must parse");
        let Ok((method, target, is_http11, headers)) = result else {
            return;
        };
        assert_eq!(method.as_str(), *want_method);
        assert_eq!(target.as_str(), *want_target);
        assert_eq!(is_http11, *want_h11);
        if target == "/v1/node_d" {
            let vals: Vec<&str> = headers
                .get_all("x-tag")
                .iter()
                .filter_map(|hv| hv.to_str().ok())
                .collect();
            assert_eq!(vals, vec!["one", "two"]);
            assert_eq!(
                headers.get("x-tab").and_then(|hv| hv.to_str().ok()),
                Some("a\tb")
            );
            assert_eq!(
                headers
                    .get("content-length")
                    .and_then(|hv| hv.to_str().ok()),
                Some("0")
            );
        }
    }
    let err_inputs: &[&[u8]] = &[
        b"GET /v1/a HTTP/1.1\r\nX-Raw: \xff",
        b"ONLYMETHOD",
        b"GET /v1/a",
        b" /v1/a HTTP/1.1",
        b"GE\tT /v1/a HTTP/1.1",
    ];
    for err_wire in err_inputs {
        let result = parse_h1_request_head(err_wire);
        assert!(
            result.is_err(),
            "baseline rejected malformed head must remain rejected"
        );
    }
}
