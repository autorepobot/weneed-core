// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[tokio::test]
async fn successful_connect_starts_the_tunnel_immediately_after_the_head() {
    use tokio::net::{TcpListener, TcpStream};

    let bound = Duration::from_secs(30);
    tokio::time::timeout(bound, async {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind");
        let local = listener.local_addr().expect("loopback");
        let (client, accepted) = tokio::join!(TcpStream::connect(local), listener.accept());
        let mut client = client.expect("connect");
        let (stream, peer) = accepted.expect("accept");
        let mut server = InboundClientIo::from_plain(stream, local, peer);
        write_connect_200(
            &mut server,
            &CancellationToken::new(),
            Instant::now() + bound,
        )
        .await
        .expect("CONNECT response");
        server
            .write_all(b"tunnel")
            .await
            .expect("first tunneled bytes");
        server.shutdown().await.expect("end tunnel");
        let mut wire = Vec::new();
        client
            .read_to_end(&mut wire)
            .await
            .expect("complete response");
        assert_eq!(wire, b"HTTP/1.1 200 Connection Established\r\n\r\ntunnel");
    })
    .await
    .expect("CONNECT handshake and first payload");
}

struct Upstream<'a>(&'a [u8]);

impl NativeSocksRead for Upstream<'_> {
    fn read<'a>(
        &'a mut self,
        output: &'a mut [u8],
    ) -> impl std::future::Future<Output = io::Result<usize>> + Send + 'a {
        std::future::ready(std::io::Read::read(&mut self.0, output))
    }
}

async fn forward(status: u16, head: bool, length: &str) -> (HttpBodyFraming, String) {
    let prefix = format!("HTTP/1.1 {status} Response\r\nX-Result: retained\r\n");
    let suffix = format!("Content-Length: {length}\r\n\r\n");
    let mut buffered = prefix.into_bytes();
    let response = read_upstream_response_head(
        &mut Upstream(suffix.as_bytes()),
        &mut buffered,
        head,
        true,
        None,
    )
    .await
    .expect("complete upstream head");
    assert!(!response.client_close);
    let wire = serialize_client_response_head(&response);
    assert!(wire.contains("x-result: retained\r\n"));
    assert!(wire.ends_with("\r\n\r\n"));
    (response.framing, wire)
}

#[tokio::test]
async fn no_content_and_informational_responses_never_forward_a_length() {
    for (status, head) in [(204, false), (204, true), (100, false), (103, true)] {
        for length in ["0", "42"] {
            let (framing, wire) = forward(status, head, length).await;
            assert_eq!(framing, HttpBodyFraming::None);
            assert!(
                !wire.to_ascii_lowercase().contains("content-length:"),
                "{wire:?}"
            );
        }
    }
}

#[tokio::test]
async fn head_and_not_modified_keep_metadata_while_normal_data_keeps_framing() {
    for (status, head, length, body) in [
        (200, true, 4_294_967_296, HttpBodyFraming::None),
        (304, false, 42, HttpBodyFraming::None),
        (304, true, 0, HttpBodyFraming::None),
        (200, false, 0, HttpBodyFraming::ContentLength(0)),
        (200, false, 42, HttpBodyFraming::ContentLength(42)),
        (205, false, 0, HttpBodyFraming::ContentLength(0)),
    ] {
        let length: u64 = length;
        let (framing, wire) = forward(status, head, &length.to_string()).await;
        assert_eq!(framing, body);
        assert_eq!(wire.matches("Content-Length:").count(), 1);
        assert!(wire.contains(&format!("Content-Length: {length}\r\n")));
    }
}
