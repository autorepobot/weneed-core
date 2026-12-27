// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{RequestDecoder, VmessServerReadHalf};
use std::io::ErrorKind;
use tokio::io::AsyncReadExt;
use weneed_vmess_wire::{BodyOptions, Command, ParsedServerRequest, Security, ServerSession};
use weneed_xhttp::upload_boundary::UploadBoundary;

fn request(
    bytes: &[u8],
    command: Command,
    boundary: &UploadBoundary,
) -> VmessServerReadHalf<std::io::Cursor<Vec<u8>>> {
    let body_options = BodyOptions {
        chunk_stream: true,
        chunk_masking: false,
        global_padding: false,
        ..BodyOptions::default()
    };
    let request = ParsedServerRequest {
        request_key: [1; 16],
        request_iv: [2; 16],
        response_header_v: 3,
        wire_option: body_options.to_wire_option(),
        security: Security::None,
        command,
        destination: None,
        body_options,
    };
    let (_, decoder, _) = ServerSession::into_parts(&request).expect("request codec");
    VmessServerReadHalf::new(
        std::io::Cursor::new(bytes.to_vec()),
        RequestDecoder {
            codec: decoder,
            boundary: Some(boundary.clone()),
        },
    )
}

#[tokio::test]
async fn stream_and_mux_deliver_the_valid_prefix_then_reject_coalesced_surplus() {
    for command in [Command::Tcp, Command::Mux] {
        for surplus in [false, true] {
            let marker = UploadBoundary::default();
            let mut data = b"\0\x03abc\0\0".to_vec();
            if surplus {
                data.push(7);
            }
            let mut reader = request(&data, command, &marker);
            let mut out = [0; 3];
            reader.read_exact(&mut out).await.expect("prefix");
            assert_eq!(&out, b"abc");
            assert!(marker.ended_at().is_some());
            for _ in 0..2 {
                let result = reader.read(&mut out).await;
                if surplus {
                    assert_eq!(result.expect_err("surplus").kind(), ErrorKind::InvalidData);
                } else {
                    assert_eq!(result.expect("end"), 0);
                }
            }
        }
    }
}

#[cfg(feature = "udp-relay")]
#[tokio::test]
async fn datagram_terminal_signals_the_request_owner_without_ending_the_response() {
    let marker = UploadBoundary::default();
    let mut reader = request(b"\0\x03one\0\x03two\0\0", Command::Udp, &marker);
    for packet in [b"one", b"two"] {
        assert_eq!(
            reader.read_packet().await.expect("packet").as_deref(),
            Some(packet.as_slice())
        );
    }
    assert!(reader.read_packet().await.expect("terminal").is_none());
    assert!(marker.ended_at().is_some());
}

#[cfg(feature = "udp-relay")]
#[tokio::test]
async fn datagram_reader_remembers_coalesced_trailing_bytes() {
    let marker = UploadBoundary::default();
    let mut reader = request(b"\0\x03one\0\0x", Command::Udp, &marker);
    assert_eq!(
        reader.read_packet().await.expect("packet").as_deref(),
        Some(b"one".as_slice())
    );
    for _ in 0..2 {
        assert_eq!(
            reader.read_packet().await.expect_err("extra byte").kind(),
            ErrorKind::InvalidData
        );
    }
    assert!(marker.ended_at().is_some());
}
