// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::super::handlers::{ImmediateResponse, send_immediate};
use super::StatusCode;

async fn reply(status: StatusCode, head: bool, body: &[u8]) -> (String, Vec<u8>) {
    let mut wire = Vec::new();
    let response = ImmediateResponse {
        status,
        content_type: None,
        extra_headers: vec![("X-Result".into(), "retained".into())],
        body: body.to_vec(),
    };
    send_immediate(&mut wire, response, true, head)
        .await
        .expect("write API response");
    let end = wire
        .windows(4)
        .position(|s| s == b"\r\n\r\n")
        .expect("headers")
        + 4;
    let fields = String::from_utf8(wire[..end].to_vec()).expect("ASCII headers");
    assert!(fields.starts_with(&format!("HTTP/1.1 {} ", status.as_u16())));
    assert!(fields.contains("Connection: keep-alive\r\n"));
    assert!(fields.contains("X-Result: retained\r\n"));
    (fields, wire[end..].to_vec())
}

#[tokio::test]
async fn no_content_preflight_and_informational_replies_have_no_length() {
    for status in [
        StatusCode::NO_CONTENT,
        StatusCode::CONTINUE,
        StatusCode::EARLY_HINTS,
    ] {
        for head in [false, true] {
            let (fields, body) = reply(status, head, &[]).await;
            assert!(
                !fields.to_ascii_lowercase().contains("content-length:"),
                "{fields:?}"
            );
            assert_eq!(body.as_slice(), b"");
        }
    }
}

#[tokio::test]
async fn only_get_transmits_the_representation_and_head_keeps_its_length() {
    for head in [false, true] {
        let (fields, body) = reply(StatusCode::OK, head, b"sample").await;
        assert_eq!(fields.matches("Content-Length:").count(), 1);
        assert!(fields.contains("Content-Length: 6\r\n"));
        assert_eq!(body.as_slice(), if head { &[][..] } else { &b"sample"[..] });
    }
    let (fields, body) = reply(StatusCode::OK, false, &[]).await;
    assert!(fields.contains("Content-Length: 0\r\n"));
    assert_eq!(body.as_slice(), b"");
    // This API writer has no selected-representation metadata for a 304.
    let (fields, body) = reply(StatusCode::NOT_MODIFIED, false, &[]).await;
    assert!(
        !fields.to_ascii_lowercase().contains("content-length:"),
        "{fields:?}"
    );
    assert_eq!(body.as_slice(), b"");
}
