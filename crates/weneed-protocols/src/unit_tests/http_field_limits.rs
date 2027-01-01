// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A framing limit applies to the bytes before the terminator, independent
//! of which read contains the last delimiter byte or the first body byte.

use super::*;
use tokio::io::DuplexStream;

struct Input(DuplexStream);

impl NativeSocksRead for Input {
    async fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        self.0.read(dst).await
    }
}

const TAIL: &[u8] = b"tail";
const BOUND: Duration = Duration::from_secs(30);

async fn split(
    prefix: &[u8],
    size: usize,
    delimiter: &[u8],
    cut: Option<usize>,
) -> (Vec<u8>, DuplexStream) {
    let mut buffered = prefix.to_vec();
    buffered.resize(size, b'x');
    buffered.extend_from_slice(delimiter);
    buffered.extend_from_slice(TAIL);
    let (mut peer, reader) = tokio::io::duplex(64);
    if let Some(cut) = cut {
        let suffix = buffered.split_off(cut);
        peer.write_all(&suffix).await.expect("final fragment");
    }
    peer.shutdown().await.expect("complete wire input");
    (buffered, reader)
}

#[tokio::test(start_paused = true)]
async fn request_head_limit_is_independent_of_the_terminator_split() {
    let max = MAX_HTTP_HEAD_BYTES;
    let prefix = b"GET http://test.invalid/ HTTP/1.1\r\nHost: test.invalid\r\nX-Pad: ";
    for size in [max, max - 1, max + 1] {
        for cut in [
            None,
            Some(size - 1),
            Some(size),
            Some(size + 1),
            Some(size + 2),
            Some(size + 3),
        ] {
            let (mut buf, reader) = split(prefix, size, b"\r\n\r\n", cut).await;
            let addr = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
            let mut client = InboundClientIo::from_plain(reader, addr, addr);
            let got =
                read_proxy_request(&mut client, &mut buf, BOUND, &CancellationToken::new()).await;
            if size <= max {
                assert!(
                    matches!(got, Ok(Some(_))),
                    "size={size}, cut={cut:?}, status={:?}",
                    got.err()
                );
                assert_eq!(buf, TAIL, "request read-ahead size={size} cut={cut:?}");
            } else {
                assert_eq!(
                    got.err(),
                    Some(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE),
                    "size={size}, cut={cut:?}"
                );
            }
        }
    }
}

async fn upstream(size: usize, cut: Option<usize>) -> io::Result<Vec<u8>> {
    let prefix = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nX-Pad: ";
    let (mut buf, reader) = split(prefix, size, b"\r\n\r\n", cut).await;
    let head = read_upstream_response_head(&mut Input(reader), &mut buf, false, true, None).await?;
    assert_eq!(head.framing, HttpBodyFraming::ContentLength(4));
    Ok(buf)
}

#[tokio::test(start_paused = true)]
async fn a_complete_oversize_upstream_head_is_rejected_even_with_body_read_ahead() {
    let size = MAX_HTTP_HEAD_BYTES + 1;
    for cut in [None, Some(size - 2), Some(size - 1), Some(size + 2)] {
        let error = upstream(size, cut)
            .await
            .expect_err("oversize upstream head");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "cut={cut:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn legal_upstream_heads_complete_at_the_limit_without_consuming_the_body() {
    for size in [MAX_HTTP_HEAD_BYTES, MAX_HTTP_HEAD_BYTES - 1] {
        for cut in [
            None,
            Some(size - 1),
            Some(size),
            Some(size + 1),
            Some(size + 2),
            Some(size + 3),
        ] {
            let tail = upstream(size, cut)
                .await
                .unwrap_or_else(|e| panic!("size={size}, cut={cut:?}: {e}"));
            assert_eq!(tail, TAIL, "response read-ahead size={size} cut={cut:?}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn chunk_and_trailer_line_limit_is_independent_of_the_crlf_split() {
    let max = MAX_CHUNK_LINE_BYTES;
    for size in [max + 1, max, max - 1] {
        for cut in [None, Some(size - 1), Some(size), Some(size + 1)] {
            let (mut buf, reader) = split(b"4;ext=", size, b"\r\n", cut).await;
            let got = read_chunk_size_line_from_socks(&mut Input(reader), &mut buf).await;
            if size > max {
                assert_eq!(
                    got.expect_err("oversize chunk line").kind(),
                    io::ErrorKind::InvalidData
                );
            } else {
                assert_eq!(got.expect("valid chunk size"), 4);
                assert_eq!(buf, TAIL, "chunk read-ahead size={size} cut={cut:?}");
            }
        }
    }
}
