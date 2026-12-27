// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[tokio::test]
async fn header_reader_requires_terminator_within_limit() {
    let first = b"GET / HTTP/1.1\r\n";
    let second = b"Host: example.test\r\n\r\nextra";
    let mut split = first.as_slice().chain(second.as_slice());
    let head = read_http01_headers(&mut split)
        .await
        .expect("complete segmented head");
    assert_eq!(head, b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n");
    assert!(read_http01_headers(&mut first.as_slice()).await.is_none());
    let mut oversized = vec![b'x'; 16_383];
    oversized.extend_from_slice(b"\r\n\r\n");
    assert!(
        read_http01_headers(&mut oversized.as_slice())
            .await
            .is_none()
    );
}

#[tokio::test]
async fn http01_listener_waits_for_host_header_across_segments() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind loopback http01 listener");
    let local_addr = listener.local_addr().expect("query loopback listener addr");
    let port = local_addr.port();
    let registry = Arc::new(Http01ChallengeRegistry::default());
    registry.insert(
        "tokstream".to_owned(),
        "split.example.test".to_owned(),
        "tokstream.keyauth".to_owned(),
    );
    let stop_token = CancellationToken::new();
    let server_handle = tokio::spawn(serve_http01_listener(
        listener,
        local_addr,
        Arc::clone(&registry),
        stop_token.clone(),
    ));

    let mut client = tokio::net::TcpStream::connect(local_addr)
        .await
        .expect("connect loopback http01 client");
    let prefix_only = "GET /.well-known/acme-challenge/tokstream HTTP/1.1\r\n";
    client
        .write_all(prefix_only.as_bytes())
        .await
        .expect("write request line segment");

    let suffix_headers = format!("Host: split.example.test:{port}\r\nConnection: close\r\n\r\n");
    client
        .write_all(suffix_headers.as_bytes())
        .await
        .expect("write host header segment");
    let mut reply_text = String::new();
    tokio::time::timeout(
        Duration::from_secs(10),
        client.read_to_string(&mut reply_text),
    )
    .await
    .expect("http01 final response arrived before deadline")
    .expect("http01 final response readable");
    assert!(
        reply_text.starts_with("HTTP/1.1 200 OK") && reply_text.ends_with("tokstream.keyauth"),
        "http01 split request must return exact key authorization: {reply_text}"
    );

    stop_token.cancel();
    server_handle
        .await
        .expect("http01 listener task joined cleanly");
}

#[tokio::test]
async fn http01_listener_serves_complete_request_in_one_segment() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind control loopback listener");
    let local_addr = listener.local_addr().expect("query loopback listener addr");
    let port = local_addr.port();
    let registry = Arc::new(Http01ChallengeRegistry::default());
    registry.insert(
        "tokctrl".to_owned(),
        "ctrl.example.test".to_owned(),
        "tokctrl.control_auth".to_owned(),
    );
    let stop_token = CancellationToken::new();
    let server_handle = tokio::spawn(serve_http01_listener(
        listener,
        local_addr,
        Arc::clone(&registry),
        stop_token.clone(),
    ));

    let mut client = tokio::net::TcpStream::connect(local_addr)
        .await
        .expect("connect control loopback client");
    let full_request = format!(
        "GET /.well-known/acme-challenge/tokctrl HTTP/1.1\r\nHost: CTRL.EXAMPLE.TEST.:{port}\r\nConnection: close\r\n\r\n"
    );
    client
        .write_all(full_request.as_bytes())
        .await
        .expect("write complete control request");
    let mut reply_text = String::new();
    tokio::time::timeout(
        Duration::from_secs(10),
        client.read_to_string(&mut reply_text),
    )
    .await
    .expect("control response arrived before deadline")
    .expect("control response readable");
    assert!(
        reply_text.starts_with("HTTP/1.1 200 OK") && reply_text.ends_with("tokctrl.control_auth"),
        "http01 control request must return exact key authorization: {reply_text}"
    );

    stop_token.cancel();
    server_handle
        .await
        .expect("control listener task joined cleanly");
}
