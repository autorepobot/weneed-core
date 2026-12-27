// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[test]
fn chunk_size_accepts_bws_before_semicolon() {
    assert_eq!(
        parse_chunk_size_bytes(b"1a ;foo=bar").expect("BWS before semicolon is valid"),
        26
    );
    assert_eq!(
        parse_chunk_size_bytes(b"a\t; ext=\"q;z\"").expect("HTAB BWS before semicolon is valid"),
        10
    );
    assert_eq!(
        parse_chunk_size_bytes(b"0 \t; pad").expect("last-chunk BWS before semicolon is valid"),
        0
    );
}

#[test]
fn chunk_size_still_rejects_invalid_hex_context() {
    assert!(parse_chunk_size_bytes(b" 5;foo=bar").is_err());
    assert!(parse_chunk_size_bytes(b"5 ").is_err());
    assert!(parse_chunk_size_bytes(b";foo=bar").is_err());
    assert!(parse_chunk_size_bytes(b"zz;foo=bar").is_err());
    assert!(parse_chunk_size_bytes(b"10000000000000000;big").is_err());
    assert_eq!(
        parse_chunk_size_bytes(b"0").expect("plain zero chunk size valid"),
        0
    );
    assert_eq!(
        parse_chunk_size_bytes(b"FF;ext=1").expect("plain hex with extension valid"),
        255
    );
}
