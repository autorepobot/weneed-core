// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

fn decode_keep_alive(wire: &[u8]) -> Option<bool> {
    match decode_h1_request_head(wire, H1CodecLimits::default()) {
        Ok(H1HeadDecode::Complete { head, .. }) => Some(head.keep_alive()),
        Ok(H1HeadDecode::Incomplete) | Err(_) => None,
    }
}

#[test]
fn http1_connection_lists_ignore_empty_elements() {
    let close_cases: [&[u8]; 6] = [
            b"GET /dns-query HTTP/1.1\r\nHost: dns.example\r\nConnection: close,\r\n\r\n",
            b"GET /dns-query HTTP/1.1\r\nHost: dns.example\r\nConnection: , close\r\n\r\n",
            b"GET /dns-query HTTP/1.1\r\nHost: dns.example\r\nConnection: close , \t , keep-alive\r\n\r\n",
            b"GET /dns-query HTTP/1.1\r\nHost: dns.example\r\nConnection: close,\r\nConnection: keep-alive\r\n\r\n",
            b"GET /dns-query HTTP/1.1\r\nHost: dns.example\r\nConnection: , , , close\r\n\r\n",
            b"GET /dns-query HTTP/1.0\r\nConnection: close,\r\n\r\n",
        ];
    for wire in close_cases {
        assert!(
            matches!(decode_keep_alive(wire), Some(false)),
            "http1-connection-empty-list-elements-must-be-ignored"
        );
    }
    let keep_cases: [&[u8]; 3] = [
        b"GET /dns-query HTTP/1.0\r\nConnection: , keep-alive\r\n\r\n",
        b"GET /dns-query HTTP/1.0\r\nConnection: ,keep-alive,\r\n\r\n",
        b"GET /dns-query HTTP/1.1\r\nHost: dns.example\r\nConnection: \t \r\n\r\n",
    ];
    for wire in keep_cases {
        assert!(
            matches!(decode_keep_alive(wire), Some(true)),
            "http1-connection-empty-list-elements-must-be-ignored"
        );
    }
}

#[test]
fn http1_connection_valid_tokens_and_invalid_controls_hold() {
    let valid_cases: [(&[u8], bool); 3] = [
            (
                b"GET /dns-query HTTP/1.1\r\nHost: dns.example\r\nConnection: close\r\n\r\n",
                false,
            ),
            (
                b"GET /dns-query HTTP/1.1\r\nHost: dns.example\r\nConnection: keep-alive, close\r\n\r\n",
                false,
            ),
            (
                b"GET /dns-query HTTP/1.0\r\nConnection: keep-alive\r\n\r\n",
                true,
            ),
        ];
    for (wire, wanted) in valid_cases {
        assert_eq!(
            decode_keep_alive(wire),
            Some(wanted),
            "ordinary connection token behavior must stay unchanged"
        );
    }
    let token_err_cases: [&[u8]; 4] = [
        b"GET /dns-query HTTP/1.1\r\nHost: dns.example\r\nConnection: close;bad\r\n\r\n",
        b"GET /dns-query HTTP/1.1\r\nHost: dns.example\r\nConnection: close,,bad;\r\n\r\n",
        b"GET /dns-query HTTP/1.1\r\nHost: dns.example\r\nConnection: bad token\r\n\r\n",
        b"GET /dns-query HTTP/1.1\r\nHost: dns.example\r\nConnection: \"close\"\r\n\r\n",
    ];
    for wire in token_err_cases {
        assert!(
            matches!(
                decode_h1_request_head(wire, H1CodecLimits::default()),
                Err(H1CodecError::InvalidConnectionToken)
            ),
            "non-token connection options must stay rejected"
        );
    }
    assert!(
        matches!(
            decode_h1_request_head(
                b"GET / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n",
                H1CodecLimits::default(),
            ),
            Err(H1CodecError::UnsupportedUpgrade)
        ),
        "upgrade requests must stay rejected"
    );
    assert!(
        matches!(
            decode_h1_request_head(
                b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n",
                H1CodecLimits::default(),
            ),
            Err(H1CodecError::MissingHost)
        ),
        "missing host must stay rejected"
    );
}
