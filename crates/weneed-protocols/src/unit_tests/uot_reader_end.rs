// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{TokioUotIo, UotLengthReader, UotMultiReader};
use std::io::{Cursor, ErrorKind};

#[tokio::test]
async fn connected_end_requires_a_length_boundary_and_preserves_empty_packets() {
    let mut reader = UotLengthReader::new(TokioUotIo(Cursor::new(b"\0\0")));
    assert_eq!(reader.recv_or_end().await.expect("empty packet"), Some(Vec::new()));
    assert!(reader.recv_or_end().await.expect("end").is_none());
    let packet = b"\0\x03abc";
    for n in 1..packet.len() {
        let mut reader = UotLengthReader::new(TokioUotIo(Cursor::new(&packet[..n])));
        assert_eq!(reader.recv_or_end().await.expect_err("incomplete").kind(), ErrorKind::UnexpectedEof);
    }
}

#[tokio::test]
async fn multi_target_eof_distinguishes_partial_addresses_and_partial_payloads() {
    for packet in [
        &b"\0\x7f\0\0\x01\0\x35\0\x03abc"[..],
        &b"\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01\0\x35\0\x03abc"[..],
        &b"\x02\x04test\0\x35\0\x03abc"[..],
    ] {
        for split in 0..packet.len() {
            let mut wire = packet.to_vec();
            wire.extend_from_slice(&packet[..split]);
            let mut reader = UotMultiReader::new(TokioUotIo(Cursor::new(wire)));
            let (target, data) = reader.recv_or_end().await.expect("packet").expect("first");
            assert_eq!(target.port(), 53);
            assert_eq!(data, b"abc");
            let result = reader.recv_or_end().await;
            if split == 0 {
                assert!(result.expect("clean end").is_none());
            } else {
                assert_eq!(result.expect_err("truncated packet").kind(), ErrorKind::UnexpectedEof);
            }
        }
    }
}
