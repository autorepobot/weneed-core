// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

async fn receive(data: &[u8]) -> Result<CertHttpResponse, String> {
    let (input, mut server) = tokio::io::duplex(data.len().max(1));
    server
        .write_all(data)
        .await
        .expect("queue certificate response");
    server
        .shutdown()
        .await
        .expect("finish certificate response");
    CertHttpClient::finish_request(
        "GET",
        Box::new(input),
        Instant::now() + Duration::from_secs(30),
        &CancellationToken::new(),
    )
    .await
}

#[tokio::test]
async fn informational_certificate_headers_do_not_supply_response_metadata() {
    let input = b"HTTP/1.1 100 Continue\r\n\r\n\
                  HTTP/1.1 103 Early Hints\r\nLocation: /hint\r\nX-Opaque: \x80\r\n\r\n\
                  HTTP/1.1 200 OK\r\nLocation: /final\r\nContent-Length: 4\r\n\r\ndata";
    let response = receive(input).await.expect("certificate response");
    assert_eq!(response.status, 200);
    assert_eq!(response.header_first("location"), Some("/final"));
    assert_eq!(response.body, b"data");
}

#[tokio::test]
async fn informational_certificate_response_must_be_followed_by_a_final_head() {
    assert!(receive(b"HTTP/1.1 103 Early Hints\r\n\r\n").await.is_err());
    let terminal = b"HTTP/1.1 101 Switching Protocols\r\n\r\nHTTP/1.1 200 OK\r\n\r\n";
    let reply = receive(terminal).await.expect("protocol switch");
    assert_eq!(reply.status, 101);
    assert_eq!(reply.body.as_slice(), b"");
}
