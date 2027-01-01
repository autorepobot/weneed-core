// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::http_proxy_inbound::execute_http_exchange_on_upstream;
use crate::native_socks_transport::{NativeSocksRead, NativeSocksWrite, NativeStreamingWrite};
use std::future::ready;
use tokio::net::{TcpListener, TcpStream};

struct Response<'a> {
    remaining: &'a [u8],
    read_limit: usize,
    eof_reads: usize,
}

impl NativeSocksRead for Response<'_> {
    fn read<'a>(
        &'a mut self,
        output: &'a mut [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a {
        let take = output.len().min(self.read_limit);
        let result = std::io::Read::read(&mut self.remaining, &mut output[..take]);
        self.eof_reads += usize::from(matches!(result, Ok(0)));
        ready(result)
    }
}

#[derive(Default)]
struct Request {
    bytes: Vec<u8>,
    finished: bool,
    closed: bool,
}

impl NativeSocksWrite for Request {
    fn session_id(&self) -> Option<&str> {
        None
    }
    fn write<'a>(
        &'a mut self,
        input: &'a [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a {
        self.bytes.extend_from_slice(input);
        ready(Ok(input.len()))
    }
    fn close_session(&mut self) -> impl Future<Output = io::Result<()>> + Send + '_ {
        self.closed = true;
        ready(Ok(()))
    }
    fn abort_session(&self) {}
}

impl NativeStreamingWrite for Request {
    type EndObservation = ();

    fn finish_upload(&mut self) -> impl Future<Output = io::Result<()>> + Send + '_ {
        self.finished = true;
        ready(Ok(()))
    }
}

struct Exchange {
    result: io::Result<HttpExchangeOutcome>,
    wire: String,
    eof_reads: usize,
}

async fn forward(response: &str, read_limit: usize, head: bool) -> Exchange {
    tokio::time::timeout(Duration::from_secs(30), async {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind HTTP client fixture");
        let addr = listener.local_addr().expect("listener address");
        let (client, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let (stream, peer) = accepted.expect("accept client");
        let mut stream = InboundClientIo::from_plain(stream, addr, peer);
        let mut reader = Response {
            remaining: response.as_bytes(),
            read_limit,
            eof_reads: 0,
        };
        let mut writer = Request::default();
        let method = if head { "HEAD" } else { "GET" };
        let request =
            format!("{method} / HTTP/1.1\r\nHost: test.invalid\r\nConnection: close\r\n\r\n");
        let result = execute_http_exchange_on_upstream(
            &mut stream,
            &mut Vec::new(),
            PreparedForwardHttpRequest {
                head_bytes: request.as_bytes(),
                host_port_label: "test.invalid",
                is_head: head,
                client_http11: true,
                expect_continue: false,
                framing: HttpBodyFraming::None,
            },
            true,
            &mut reader,
            &mut writer,
            None,
            &CancellationToken::new(),
            &[],
        )
        .await;
        assert_eq!(writer.bytes, request.as_bytes());
        assert!(writer.finished && writer.closed);
        drop(stream);
        let mut wire = String::new();
        client
            .expect("connect client")
            .read_to_string(&mut wire)
            .await
            .expect("read client response through EOF");
        Exchange {
            result,
            wire,
            eof_reads: reader.eof_reads,
        }
    })
    .await
    .expect("forward exchange completed")
}

#[tokio::test]
async fn empty_responses_consume_their_own_framing_before_publication() {
    for limit in [1, 4096] {
        for (tail, close) in [
            ("Content-Length: 0\r\n\r\n", false),
            ("Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n", false),
            (
                "Transfer-Encoding: chunked\r\n\r\n00;ext=ok\r\nX-End: yes\r\n\r\n",
                false,
            ),
            ("\r\n", true),
        ] {
            let response = format!(
                "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 205 Reset Content\r\nX-Result: ok\r\n{tail}"
            );
            let exchange = forward(&response, limit, false).await;
            let outcome = exchange.result.expect("valid empty response");
            let wire = exchange.wire;
            assert!(
                wire.starts_with("HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 205 Reset Content\r\n"),
                "{wire}"
            );
            assert!(wire.contains("x-result: ok\r\n"));
            assert!(wire.ends_with("Content-Length: 0\r\n\r\n"), "{wire}");
            assert!(!wire.contains("Transfer-Encoding:"));
            assert_eq!(outcome.downlink_bytes, wire.len() as u64);
            assert_eq!(outcome.keep_alive, !close);
            assert_eq!(exchange.eof_reads, usize::from(close));
        }
    }
}

#[tokio::test]
async fn nonempty_or_truncated_responses_fail_before_sending_a_success_status() {
    for limit in [1, 4096] {
        for (tail, eof) in [
            ("Content-Length: 4\r\n\r\n", false),
            ("Content-Length: 4\r\n\r\ndata", false),
            (
                "Transfer-Encoding: chunked\r\n\r\n1\r\nX\r\n0\r\n\r\n",
                false,
            ),
            ("Transfer-Encoding: chunked\r\n\r\n0\r\n", true),
            ("Transfer-Encoding: chunked\r\n\r\nbogus\r\n", false),
            ("\r\nX", false),
        ] {
            let response = format!("HTTP/1.1 205 Reset Content\r\n{tail}");
            let exchange = forward(&response, limit, false).await;
            let error = exchange.result.err().expect("invalid 205 accepted");
            assert_eq!(
                error.kind(),
                if eof {
                    io::ErrorKind::UnexpectedEof
                } else {
                    io::ErrorKind::InvalidData
                }
            );
            assert_eq!(exchange.eof_reads, usize::from(eof), "{tail:?}");
            assert_eq!(
                exchange.wire,
                "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
            );
        }
    }
}

#[tokio::test]
async fn head_and_regular_data_keep_their_framing() {
    for headers in [
        "",
        "Content-Length: 0\r\n",
        "Transfer-Encoding: chunked\r\n",
    ] {
        let response = format!("HTTP/1.1 205 Reset Content\r\n{headers}\r\n");
        let head = forward(&response, 1, true).await;
        assert!(head.result.expect("HEAD response").keep_alive);
        assert_eq!(head.eof_reads, 0, "{headers:?}");
        assert!(head.wire.starts_with("HTTP/1.1 205 "));
        assert_eq!(
            head.wire.contains("Content-Length: 0"),
            headers.starts_with("Content-Length")
        );
        assert!(head.wire.ends_with("\r\n\r\n"));
    }
    for (headers, body, keep_alive) in [
        ("Content-Length: 4\r\n", "data", true),
        ("Transfer-Encoding: chunked\r\n", "4\r\ndata\r\n0\r\n\r\n", true),
        ("Connection: close\r\n", "data", false),
    ] {
        let response = format!("HTTP/1.1 200 OK\r\n{headers}\r\n{body}");
        let exchange = forward(&response, 1, false).await;
        assert_eq!(exchange.result.expect("regular response").keep_alive, keep_alive);
        let expected = format!("\r\n\r\n{body}");
        assert!(exchange.wire.ends_with(expected.as_str()));
    }
}
