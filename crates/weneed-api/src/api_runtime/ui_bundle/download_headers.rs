// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

async fn read_status(data: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let (input, mut server) = tokio::io::duplex(data.len().max(1));
    server.write_all(data).await.expect("queue UI response");
    server.shutdown().await.expect("finish UI response");
    let mut client = UiHttpCarrier::Plain(Box::new(input));
    let limit = Instant::now() + Duration::from_secs(30);
    let cancel = CancellationToken::new();
    let (status, headers, leftover) = read_http_response_head(&mut client, limit, &cancel).await?;
    if status != 200 {
        return Ok((status, Vec::new()));
    }
    assert!(!headers.contains_key("location"));
    let content =
        read_ui_http_200_body(&mut client, &headers, &leftover, 128, limit, &cancel).await?;
    Ok((status, content))
}

#[tokio::test]
async fn informational_ui_headers_leave_archive_bytes_and_length_untouched() {
    let input = b"HTTP/1.1 103 Early Hints\r\nLocation: /hint\r\n\r\n\
                  HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npack";
    assert_eq!(
        read_status(input).await.expect("UI archive"),
        (200, b"pack".to_vec())
    );
}

#[tokio::test]
async fn informational_ui_headers_require_a_complete_final_head() {
    assert!(
        read_status(b"HTTP/1.1 103 Early Hints\r\n\r\n")
            .await
            .is_err()
    );
    let mut data = b"HTTP/1.1 200 OK\r\nX-Extra: ".to_vec();
    data.resize(MAX_UI_HEADER_BYTES + 1, b'a');
    data.extend_from_slice(b"\r\n\r\n");
    assert!(read_status(&data).await.is_err());
}
