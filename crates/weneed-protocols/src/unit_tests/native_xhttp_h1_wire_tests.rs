// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::collections::VecDeque;

enum Step {
    Data(&'static [u8]),
    Interrupted,
    Pending,
    Error(io::ErrorKind),
}

struct Script {
    input: VecDeque<Step>,
    writes: Vec<u8>,
    max_write: usize,
    interrupt_write: bool,
}

impl Script {
    fn new(input: impl IntoIterator<Item = Step>) -> Self {
        Self {
            input: input.into_iter().collect(),
            writes: Vec::new(),
            max_write: 3,
            interrupt_write: false,
        }
    }
}

fn socket_interrupted() -> io::Error {
    io::Error::from_raw_os_error(if cfg!(windows) { 10004 } else { 4 })
}

impl AsyncRead for Script {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.input.pop_front() {
            None => Poll::Ready(Ok(())),
            Some(Step::Pending) => {
                self.input.push_front(Step::Pending);
                Poll::Pending
            }
            Some(Step::Error(kind)) => Poll::Ready(Err(kind.into())),
            Some(Step::Interrupted) => Poll::Ready(Err(socket_interrupted())),
            Some(Step::Data(data)) => {
                let length = out.remaining().min(data.len());
                out.put_slice(&data[..length]);
                if length < data.len() {
                    self.input.push_front(Step::Data(&data[length..]));
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for Script {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if std::mem::take(&mut self.interrupt_write) {
            return Poll::Ready(Err(socket_interrupted()));
        }
        let count = bytes.len().min(self.max_write);
        self.writes.extend_from_slice(&bytes[..count]);
        Poll::Ready(Ok(count))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

async fn post(input: impl IntoIterator<Item = Step>) -> io::Result<H1PostResponse<Script>> {
    H1ConnectionIo::finish_post(Script::new(input), "POST".into(), Duration::from_millis(80)).await
}

#[tokio::test]
async fn h1_final_status_and_socket_reuse_follow_the_actual_response_boundary() {
    for (steps, status, reuse) in [
        (
            vec![Step::Data(
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody",
            )],
            200,
            true,
        ),
        (
            vec![
                Step::Data(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nte"),
                Step::Interrupted,
                Step::Data(b"st\r\n0\r\nX-End: yes\r\n\r\n"),
            ],
            200,
            true,
        ),
        (
            vec![
                Step::Data(b"HTTP/1.1 100 Continue\r\n\r\n"),
                Step::Interrupted,
                Step::Data(b"HTTP/1.1 204 No Content\r\n\r\n"),
            ],
            204,
            true,
        ),
        (
            vec![Step::Data(
                b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n",
            )],
            503,
            true,
        ),
        (vec![Step::Data(b"HTTP/1.1 200 OK\r\n\r\nbody")], 200, false),
    ] {
        let result = post(steps).await.unwrap();
        assert_eq!(result.status, status);
        assert!(result.connection.is_ok(), "a complete POST retains the socket for its owner");
        assert_eq!(result.reusable, reuse);
    }
}

#[tokio::test]
async fn an_unusable_response_body_retires_the_h1_socket_after_the_final_status() {
    for (steps, kind) in [
        (
            vec![Step::Data(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nx")],
            io::ErrorKind::UnexpectedEof,
        ),
        (
            vec![Step::Data(
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nextra",
            )],
            io::ErrorKind::InvalidData,
        ),
        (
            vec![
                Step::Data(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n"),
                Step::Pending,
            ],
            io::ErrorKind::TimedOut,
        ),
    ] {
        let result = post(steps).await.unwrap();
        assert_eq!(result.status, 200);
        assert_eq!(result.connection.err().unwrap().kind(), kind);
    }
    assert_eq!(
        post([Step::Pending]).await.err().unwrap().kind(),
        io::ErrorKind::TimedOut
    );
    let upgrade = post([Step::Data(b"HTTP/1.1 101 Switching Protocols\r\n\r\n")])
        .await
        .err()
        .unwrap();
    assert!(matches!(
        upgrade.get_ref().and_then(|source| source.downcast_ref()),
        Some(weneed_stream_transport::http1::H1CodecError::UnsupportedUpgrade)
    ));
    let malformed = post([Step::Data(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
    )])
    .await
    .err()
    .unwrap();
    assert!(
        malformed
            .get_ref()
            .unwrap()
            .is::<weneed_stream_transport::http1::H1CodecError>()
    );
}

#[tokio::test]
async fn h1_stream_keeps_body_errors_and_commits_exactly_one_upload_terminator() {
    let mut stream = H1ConnectionIo::new(
        Script::new([
            Step::Data(b"HTTP/1.1 200 OK\r\n\r\ntext"),
            Step::Error(io::ErrorKind::ConnectionReset),
        ]),
        "POST".into(),
        true,
    );
    stream.io.interrupt_write = true;
    stream.write_all(b"abc").await.unwrap();
    stream.shutdown().await.unwrap();
    stream.shutdown().await.unwrap();
    assert_eq!(stream.io.writes, b"3\r\nabc\r\n0\r\n\r\n");
    assert_eq!(
        stream.write(b"late").await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    let mut body = [0; 4];
    stream.read_exact(&mut body).await.unwrap();
    assert_eq!(&body, b"text");
    assert_eq!(
        stream.read(&mut [0]).await.unwrap_err().kind(),
        io::ErrorKind::ConnectionReset
    );

    let cancelled = post([Step::Error(io::ErrorKind::Interrupted)])
        .await
        .err()
        .unwrap();
    assert_eq!(cancelled.kind(), io::ErrorKind::Interrupted);
    assert_eq!(cancelled.raw_os_error(), None);

    let mut zero = Script::new([]);
    zero.max_write = 0;
    let mut zero = H1ConnectionIo::new(zero, "POST".into(), true);
    assert_eq!(
        zero.write(b"a").await.unwrap_err().kind(),
        io::ErrorKind::WriteZero
    );
    assert_eq!(zero.io.writes, Vec::<u8>::new());
    let mut status = H1ConnectionIo::new(
        Script::new([Step::Data(
            b"HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\n\r\n",
        )]),
        "GET".into(),
        false,
    );
    let error = status.read(&mut [0]).await.unwrap_err();
    assert!(matches!(
        error
            .get_ref()
            .unwrap()
            .downcast_ref::<weneed_transport_core::PacketSendError>(),
        Some(weneed_transport_core::PacketSendError::BadStatus(409))
    ));
}

#[tokio::test]
async fn abandoned_h1_body_read_resumes_the_partial_chunk_on_the_same_stream() {
    let (socket, mut peer) = tokio::io::duplex(256);
    let mut wire = H1ConnectionIo::new(socket, "GET".into(), false);
    peer.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n4")
        .await
        .unwrap();
    let mut first = [0; 3];
    wire.read_exact(&mut first).await.unwrap();
    assert_eq!(&first, b"abc");
    let mut buffer = [0; 8];
    let mut pending = Box::pin(wire.read(&mut buffer));
    std::future::poll_fn(|cx| {
        assert!(pending.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    drop(pending);
    peer.write_all(b"\r\ndefg\r\n0\r\n\r\n").await.unwrap();
    let mut rest = Vec::new();
    wire.read_to_end(&mut rest).await.unwrap();
    assert_eq!(&rest, b"defg");
    assert!(wire.reusable);
}

#[tokio::test]
async fn aligned_h1_client_chunks_match_tls_record_budget() {
    let (socket, mut peer) = tokio::io::duplex(64 * 1024);
    let mut wire = H1ConnectionIo::new_with_chunk_limit(socket, "POST".into(), true, 16_376);
    assert_eq!(wire.preferred_write_chunk(), Some(16_376));
    let payload = vec![0x42_u8; 16_384];
    let n = wire.write(&payload).await.expect("write aligned chunk");
    assert_eq!(n, 16_376);
    wire.flush().await.expect("flush aligned chunk");
    let mut first_record = vec![0_u8; 16_384];
    peer.read_exact(&mut first_record).await.expect("read exact 16384 wire bytes");
    assert!(first_record.starts_with(b"3FF8\r\n"));
    assert!(first_record.ends_with(b"\r\n"));
}
