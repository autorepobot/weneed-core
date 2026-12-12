// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Actual h2 receive-credit queue, deliberately not polled until retirement.
//! Plain Duplex transport only; this is not a TLS/TCP completion claim.
use super::*;

const RECEIVED: usize = 65_535;
const CAPTURE_LIMIT: usize = 65_536;

#[derive(Default)]
struct QueueFacts {
    accepted: Mutex<Vec<u8>>,
    first_shutdown_bytes: AtomicUsize,
    shutdown_polls: AtomicUsize,
}

struct QueueIo {
    inner: CloseIo,
    facts: Arc<QueueFacts>,
    defer_first_shutdown: bool,
}
impl AsyncRead for QueueIo {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, out)
    }
}
impl AsyncWrite for QueueIo {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, bytes);
        if let Poll::Ready(Ok(count)) = result {
            let mut accepted = self.facts.accepted.lock().unwrap();
            assert!(accepted.len() + count <= CAPTURE_LIMIT);
            accepted.extend_from_slice(&bytes[..count]);
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let ordinal = self.facts.shutdown_polls.fetch_add(1, Ordering::AcqRel);
        if ordinal == 0 {
            let length = self.facts.accepted.lock().unwrap().len();
            self.facts.first_shutdown_bytes.store(length, Ordering::Release);
        }
        let result = Pin::new(&mut self.inner).poll_shutdown(cx);
        if matches!(result, Poll::Ready(Ok(()))) && self.defer_first_shutdown {
            // CloseIo has already recorded the real successful write half-close.
            // Delay only publication; the next poll repeats the original shutdown.
            self.defer_first_shutdown = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        result
    }
}

fn connection_credit(bytes: &[u8], has_preface: bool) -> io::Result<Vec<u32>> {
    let mut at = if has_preface { 24 } else { 0 };
    if has_preface && bytes.get(..24) != Some(&b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"[..]) {
        return Err(failure("missing original client preface"));
    }
    let mut credits = Vec::new();
    while at < bytes.len() {
        let head = bytes.get(at..at + 9).ok_or_else(|| failure("partial client frame"))?;
        let len = usize::from(head[0]) * 65_536 + usize::from(head[1]) * 256 + usize::from(head[2]);
        let payload = bytes.get(at + 9..at + 9 + len).ok_or_else(|| failure("partial client payload"))?;
        let stream = u32::from_be_bytes(head[5..9].try_into().unwrap()) & 0x7fff_ffff;
        if head[3] == 8 && stream == 0 {
            if payload.len() != 4 { return Err(failure("invalid connection credit")); }
            credits.push(u32::from_be_bytes(payload.try_into().unwrap()) & 0x7fff_ffff);
        }
        at += 9 + len;
    }
    Ok(credits)
}

async fn credit_peer(mut io: DuplexStream, facts: Arc<IoFacts>) -> io::Result<Vec<u32>> {
    let mut preface = [0; 24];
    io.read_exact(&mut preface).await?;
    if &preface != b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" { return Err(failure("preface mismatch")); }
    io.write_all(&frame(4, 0, 0, &[])).await?;
    loop {
        let (kind, flags, stream, _) = read_frame(&mut io).await?;
        match (kind, flags, stream) {
            (4, 0, 0) => io.write_all(&frame(4, 1, 0, &[])).await?,
            (4, 1, 0) => {},
            (1, flags, 1) if flags & 5 == 5 => break,
            _ => return Err(failure("unexpected frame before request")),
        }
    }
    io.write_all(&frame(1, 4, 1, &[0x88])).await?;
    let data = vec![0x5a; RECEIVED];
    let chunks = data.chunks(16_384);
    let count = chunks.len();
    for (index, chunk) in chunks.enumerate() {
        io.write_all(&frame(0, u8::from(index + 1 == count), 1, chunk)).await?;
    }
    // Send no later control frame. Only the client's pre-existing queue can
    // account for a WINDOW_UPDATE written while it closes.
    let mut tail = Vec::new();
    (&mut io).take(CAPTURE_LIMIT as u64).read_to_end(&mut tail).await?;
    if tail.len() == CAPTURE_LIMIT { return Err(failure("bounded client tail exceeded")); }
    facts.peer_observed_write_eof.store(true, Ordering::Release);
    let credit = connection_credit(&tail, false)?;
    io.shutdown().await?;
    Ok(credit)
}

async fn receive_without_credit(response: h2::client::ResponseFuture) -> io::Result<h2::RecvStream> {
    let response = response.await.map_err(failure)?;
    if response.status() != 200 { return Err(failure("response status")); }
    let mut body = response.into_body();
    let mut received = 0;
    while let Some(data) = body.data().await {
        let data = data.map_err(failure)?;
        if data.iter().any(|byte| *byte != 0x5a) { return Err(failure("response data changed")); }
        received += data.len();
    }
    if received != RECEIVED { return Err(failure("response byte count")); }
    Ok(body)
}

async fn existing_credit_case(defer_first_shutdown: bool) -> io::Result<()> {
    let (client_io, server_io) = tokio::io::duplex(65_536);
    let io_facts = Arc::new(IoFacts::default());
    let queues = Arc::new(QueueFacts::default());
    let io = QueueIo {
        inner: CloseIo { inner: client_io, facts: Arc::clone(&io_facts) },
        facts: Arc::clone(&queues), defer_first_shutdown,
    };
    let (mut sender, connection) = h2::client::handshake(io).await.map_err(failure)?;
    let mut connection = Box::pin(connection);
    let peer = tokio::spawn(credit_peer(server_io, Arc::clone(&io_facts)));
    sender = sender.ready().await.map_err(failure)?;
    let (response, send) = sender.send_request(http::Request::builder()
        .uri("https://localhost/queued-credit").body(()).unwrap(), true).map_err(failure)?;
    drop(send);
    let consumed = receive_without_credit(response);
    tokio::pin!(consumed);
    let mut body = tokio::select! {
        biased;
        body = &mut consumed => body?,
        result = connection.as_mut() => return Err(failure(format!("connection ended before credit release: {result:?}"))),
        () = tokio::time::sleep(FIXTURE_BOUND) => return Err(failure("original response fixture bound")),
    };
    if !connection_credit(&queues.accepted.lock().unwrap(), true)?.is_empty() {
        return Err(failure("credit was sent before its actual release"));
    }
    // No connection poll occurs between this real FlowControl release and
    // dropping the last stream/sender references. Credit is outside the codec.
    body.flow_control().release_capacity(RECEIVED).map_err(failure)?;
    drop(body);
    drop(sender);
    connection.as_mut().get_mut().enable_peer_close_wait();
    let completed = tokio::time::timeout(FIXTURE_BOUND, connection.as_mut()).await;
    drop(connection);
    let peer_credit = join_task(peer).await??;
    let post_writes = io_facts.writes_after_shutdown.load(Ordering::Acquire);
    if !matches!(completed, Ok(Ok(()))) {
        return Err(failure(format!("queued-credit close failed: {completed:?}; post_shutdown_writes={post_writes}; peer_credit={peer_credit:?}")));
    }
    if post_writes != 0 || !io_facts.peer_observed_write_eof.load(Ordering::Acquire) {
        return Err(failure("original close/EOF boundary changed"));
    }
    let accepted = queues.accepted.lock().unwrap();
    let first_shutdown = queues.first_shutdown_bytes.load(Ordering::Acquire);
    let expected_credit = vec![u32::try_from(RECEIVED).map_err(failure)?];
    if connection_credit(&accepted[..first_shutdown], true)? != expected_credit
        || peer_credit != expected_credit
    {
        return Err(failure("original queued WINDOW_UPDATE was not sent before shutdown"));
    }
    if defer_first_shutdown && queues.shutdown_polls.load(Ordering::Acquire) < 2 {
        return Err(failure("shutdown Pending branch was not exercised"));
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn queued_connection_credit_precedes_original_write_shutdown() -> io::Result<()> {
    existing_credit_case(false).await
}

#[tokio::test(flavor = "current_thread")]
async fn queued_connection_credit_stays_drained_when_shutdown_is_pending() -> io::Result<()> {
    existing_credit_case(true).await
}
