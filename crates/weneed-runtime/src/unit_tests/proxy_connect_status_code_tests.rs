// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[test]
fn rejects_non_three_digit_connect_status_codes() {
    assert!(
        validate_h1_connect_status(b"HTTP/1.1 0200 Tunnel Established\r\n\r\n").is_err(),
        "CONNECT status code must be a three digit decimal code"
    );
    assert!(
        validate_h1_connect_status(b"HTTP/1.1 +200 OK\r\nContent-Length: 0\r\n\r\n").is_err(),
        "CONNECT status code must be a three digit decimal code"
    );
    assert!(
        validate_h1_connect_status(b"HTTP/1.0 0299\r\n\r\n").is_err(),
        "CONNECT status code must be a three digit decimal code"
    );
}

#[test]
fn valid_two_xx_and_baseline_invalid_controls_hold() {
    assert!(
        validate_h1_connect_status(b"HTTP/1.1 200 Connection established\r\n\r\n").is_ok(),
        "standard 200 tunnel response must succeed"
    );
    assert!(
        validate_h1_connect_status(b"HTTP/1.0 204 No Content\r\n\r\n").is_ok(),
        "HTTP/1.0 204 tunnel response must succeed"
    );
    assert!(
        validate_h1_connect_status(b"HTTP/1.1 299 Custom Two Xx").is_ok(),
        "bare 299 status line without reason must succeed"
    );
    assert!(
        validate_h1_connect_status(b"HTTP/1.1   200   OK\r\nServer: proxy\r\n").is_ok(),
        "extra whitespace separators remain allowed"
    );
    assert!(
        validate_h1_connect_status(b"HTTP/1.1 2000 OK\r\n\r\n").is_err(),
        "baseline invalid response control must stay rejected"
    );
    assert!(
        validate_h1_connect_status(b"HTTP/1.1 99 Low\r\n\r\n").is_err(),
        "baseline invalid response control must stay rejected"
    );
    assert!(
        validate_h1_connect_status(b"HTTP/1.1 199 Early\r\n\r\n").is_err(),
        "baseline invalid response control must stay rejected"
    );
    assert!(
        validate_h1_connect_status(b"HTTP/1.1 300 Multiple Choices\r\n\r\n").is_err(),
        "baseline invalid response control must stay rejected"
    );
    assert!(
        validate_h1_connect_status(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n").is_err(),
        "baseline invalid response control must stay rejected"
    );
    assert!(
        validate_h1_connect_status(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").is_err(),
        "baseline invalid response control must stay rejected"
    );
    assert!(
        validate_h1_connect_status(b"HTTP/1.1 abc Bad\r\n\r\n").is_err(),
        "baseline invalid response control must stay rejected"
    );
    assert!(
        validate_h1_connect_status(b"HTTP/2.0 200 OK\r\n\r\n").is_err(),
        "baseline invalid response control must stay rejected"
    );
    assert!(
        validate_h1_connect_status(b"HTTP/1.1\r\n").is_err(),
        "baseline invalid response control must stay rejected"
    );
}
